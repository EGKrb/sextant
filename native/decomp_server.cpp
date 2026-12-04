// sextant-decomp: Ghidra's native decompiler (Apache-2.0, third_party/ghidra) as a server for Sextant.
//
//   sextant-decomp <specs folder>
//
// It reads commands on standard input, one per line, and answers each with "ok <bytes>\n<text>" or
// "err <bytes>\n<message>" on standard output:
//
//   load <language id>:<compiler id>            the processor and compiler (x86:LE:64:default:windows)
//   map <address> <size> <ro> <file offset> <file size> <path>
//                                                a segment of the image: size bytes at address, the first
//                                                file size of them read from path at file offset (zeros after);
//                                                ro = 1: read-only (constants for the decompiler: strings,
//                                                import tables, jump tables)
//   sym <address> <name>                         the name of a function or of a global at address
//   poke <address> <hex bytes>                   bytes over the image at address (an import's slot filled with
//                                                the address of its stand-in, as a loader would)
//   decompile <address> [raw|xml]                the function at address: C, Ghidra's raw p-code listing, or
//                                                C as Ghidra's token markup (XML, with the address of each token)
//   quit
//
// Addresses and sizes are hexadecimal. "load" drops the segments and names of the previous image.
#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "loadimage.hh"
#include "database.hh"
#include "funcdata.hh"
#include "printlanguage.hh"

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#undef LoadImage
#endif

#include <cstdio>
#include <cstring>
#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

using namespace ghidra;

namespace
{
    struct Segment
    {
        uint64_t address = 0;
        uint64_t size = 0;
        bool readOnly = false;
        std::vector<uint8_t> data; // the bytes of the file (size may be larger: zeros)
    };

    std::vector<Segment> gSegments;
    std::map<uint64_t, std::vector<uint8_t>> gPokes;
    std::map<uint64_t, std::string> gSymbols;
    std::vector<std::pair<uint64_t, uint64_t>> gConstant;   // writable ranges whose bytes do not change (RELRO, GOT)
    std::string gTarget;

    std::string Hex(uint64_t value)
    {
        char text[32];
        snprintf(text, sizeof(text), "%llx", (unsigned long long)value);
        return text;
    }

    // A C identifier made from a name ("kernel32.dll!CreateFileW", "operator new")
    std::string Identifier(const std::string & label)
    {
        std::string name;
        for(char ch : label)
        {
            if(isalnum((unsigned char)ch) || ch == '_')
                name.push_back(ch);
            else if(!name.empty() && name.back() != '_')
                name.push_back('_');
        }
        while(!name.empty() && name.back() == '_')
            name.pop_back();
        if(name.empty() || isdigit((unsigned char)name[0]))
            name = "f_" + name;
        return name;
    }

    // ------------------------------------------------------------------------------ load image ---
    class ImageLoad : public LoadImage
    {
    public:
        ImageLoad() : LoadImage("sextant") {}

        AddrSpace* space = nullptr;

        void loadFill(uint1* ptr, int4 size, const Address & addr) override
        {
            memset(ptr, 0, size);
            const uint64_t start = addr.getOffset();
            for(const auto & s : gSegments)
            {
                // the overlap of [start, start + size) with the segment's file bytes
                const uint64_t lo = std::max(start, s.address);
                const uint64_t hi = std::min(start + (uint64_t)size, s.address + std::min<uint64_t>(s.size, s.data.size()));
                if(lo < hi)
                    memcpy(ptr + (lo - start), s.data.data() + (lo - s.address), (size_t)(hi - lo));
            }
            for(const auto & p : gPokes)
            {
                const uint64_t lo = std::max(start, p.first);
                const uint64_t hi = std::min(start + (uint64_t)size, p.first + p.second.size());
                if(lo < hi)
                    memcpy(ptr + (lo - start), p.second.data() + (lo - p.first), (size_t)(hi - lo));
            }
        }

        void getReadonly(RangeList & list) const override
        {
            if(!space)
                return;
            for(const auto & s : gSegments)
                if(s.readOnly && s.size)
                    list.insertRange(space, s.address, s.address + s.size - 1);
            for(const auto & c : gConstant)
                if(c.second)
                    list.insertRange(space, c.first, c.first + c.second - 1);
        }

        string getArchType() const override { return gTarget; }
        void adjustVma(long) override {}
    };

    // ---------------------------------------------------------------------------- global scope ---
    // Functions called by the decompiled code get Sextant's names
    class ImageScope : public ScopeInternal
    {
    public:
        explicit ImageScope(Architecture* glb) : ScopeInternal(0, "", glb) {}

        Funcdata* findFunction(const Address & addr) const override
        {
            Funcdata* fd = ScopeInternal::findFunction(addr);
            if(fd || addr.getSpace() != glb->getDefaultCodeSpace())
                return fd;
            auto it = gSymbols.find(addr.getOffset());
            if(it == gSymbols.end())
                return nullptr;
            auto self = const_cast<ImageScope*>(this);
            return self->addFunction(addr, makeNameUnique(Identifier(it->second)))->getFunction();
        }
    };

    class ImageArchitecture : public SleighArchitecture
    {
    public:
        ImageArchitecture(const std::string & target, std::ostream* errors) : SleighArchitecture("", target, errors) {}

    protected:
        void buildLoader(DocumentStorage &) override
        {
            collectSpecFiles(*errorstream);
            loader = new ImageLoad();
        }

        void resolveArchitecture() override
        {
            archid = getTarget();
            SleighArchitecture::resolveArchitecture();
        }

        void postSpecFile() override
        {
            Architecture::postSpecFile();
            static_cast<ImageLoad*>(loader)->space = getDefaultCodeSpace();
        }

        Scope* buildDatabase(DocumentStorage &) override
        {
            symboltab = new Database(this, true);
            Scope* global = new ImageScope(this);
            symboltab->attachScope(global, nullptr);
            return global;
        }

        // the core types with the names Ghidra's application gives them (the library's defaults are int4,
        // uint8, xunknown8...)
        void buildCoreTypes(DocumentStorage &) override
        {
            types->setCoreType("void", 1, TYPE_VOID, false);
            types->setCoreType("bool", 1, TYPE_BOOL, false);
            types->setCoreType("byte", 1, TYPE_UINT, false);
            types->setCoreType("ushort", 2, TYPE_UINT, false);
            types->setCoreType("uint", 4, TYPE_UINT, false);
            types->setCoreType("ulonglong", 8, TYPE_UINT, false);
            types->setCoreType("sbyte", 1, TYPE_INT, false);
            types->setCoreType("short", 2, TYPE_INT, false);
            types->setCoreType("int", 4, TYPE_INT, false);
            types->setCoreType("longlong", 8, TYPE_INT, false);
            types->setCoreType("float", 4, TYPE_FLOAT, false);
            types->setCoreType("double", 8, TYPE_FLOAT, false);
            types->setCoreType("float10", 10, TYPE_FLOAT, false);
            types->setCoreType("float16", 16, TYPE_FLOAT, false);
            types->setCoreType("undefined1", 1, TYPE_UNKNOWN, false);
            types->setCoreType("undefined2", 2, TYPE_UNKNOWN, false);
            types->setCoreType("undefined4", 4, TYPE_UNKNOWN, false);
            types->setCoreType("undefined8", 8, TYPE_UNKNOWN, false);
            types->setCoreType("code", 1, TYPE_CODE, false);
            types->setCoreType("char", 1, TYPE_INT, true);
            types->setCoreType("wchar16", 2, TYPE_INT, true);
            types->setCoreType("wchar32", 4, TYPE_INT, true);
            types->cacheCoreTypes();
        }
    };

    std::unique_ptr<ImageArchitecture> gArch;
    std::unique_ptr<DocumentStorage> gStore;
    bool gDirty = false;   // the image changed since the architecture was built (it reads the read-only ranges then)

    // context variables over address ranges (ARM's TMode for Thumb code ...): name, value, start, end
    struct ContextRange { std::string name; uint32_t value; uint64_t start, end; };
    std::vector<ContextRange> gContexts;
    // named globals: kind u (data of the given size, its type left to the decompiler), s (a C string),
    // w (a UTF-16 string), p (a pointer)
    struct DataSymbol { uint64_t size; char kind; std::string name; };
    std::map<uint64_t, DataSymbol> gData;

    void AddDataSymbols()
    {
        Scope* global = gArch->symboltab->getGlobalScope();
        TypeFactory* types = gArch->types;
        AddrSpace* space = gArch->getDefaultDataSpace();
        for(auto & [address, d] : gData)
        {
            Datatype* type = nullptr;
            const int4 size = (int4)std::min<uint64_t>(d.size ? d.size : 1, 0x100000);
            if(d.kind == 's')
                type = types->getTypeArray(size, types->getTypeChar(1));
            else if(d.kind == 'w')
                type = types->getTypeArray(std::max(size / 2, 1), types->getTypeChar(2));
            else if(d.kind == 'p')
                type = types->getTypePointer(types->getSizeOfPointer(), types->getBase(1, TYPE_UNKNOWN),
                                             space->getWordSize());
            else if(size == 1 || size == 2 || size == 4 || size == 8)
                type = types->getBase(size, TYPE_UNKNOWN);
            else
                type = types->getTypeArray(size, types->getBase(1, TYPE_UNKNOWN));
            try
            {
                global->addSymbol(global->makeNameUnique(Identifier(d.name)), type, Address(space, address), Address());
            }
            catch(const LowlevelError &)
            {
                // overlaps another global: left unnamed
            }
        }
    }

    // registers whose value is known when a function starts (MIPS t9, PowerPC64 r12 = the function's address)
    std::vector<std::string> gEntryRegisters;

    void ApplyContexts()
    {
        for(auto & c : gContexts)
        {
            AddrSpace* space = gArch->getDefaultCodeSpace();
            gArch->context->setVariableRegion(c.name, Address(space, c.start), Address(space, c.end), c.value);
        }
    }

    void TrackEntryRegisters(const Address & entry)
    {
        if(gEntryRegisters.empty())
            return;
        TrackedSet known = gArch->context->getTrackedSet(entry);
        TrackedSet & set = gArch->context->createSet(entry, entry + 1);
        set = known;
        for(auto & name : gEntryRegisters)
        {
            const VarnodeData & reg = gArch->translate->getRegister(name);
            set.erase(std::remove_if(set.begin(), set.end(), [&](const TrackedContext & t)
                { return t.loc.space == reg.space && t.loc.offset == reg.offset; }), set.end());
            TrackedContext t;
            t.loc = reg;
            t.val = entry.getOffset();
            set.push_back(t);
        }
    }

    bool Build(std::string & error);

    void Reply(bool ok, const std::string & text)
    {
        std::cout << (ok ? "ok " : "err ") << text.size() << "\n" << text;
        std::cout.flush();
    }

    bool Load(const std::string & target, std::string & error)
    {
        gSegments.clear();
        gSymbols.clear();
        gPokes.clear();
        gContexts.clear();
        gEntryRegisters.clear();
        gData.clear();
        gConstant.clear();
        gTarget = target;
        return Build(error);
    }

    bool Build(std::string & error)
    {
        gArch.reset();
        gStore.reset();
        gDirty = false;
        std::ostringstream errors;
        try
        {
            gStore.reset(new DocumentStorage);
            gArch.reset(new ImageArchitecture(gTarget, &errors));
            gArch->init(*gStore);
            // read-only memory is constant (Ghidra's "readonly" option)
            gArch->readonlypropagate = true;
            ApplyContexts();
            AddDataSymbols();
            return true;
        }
        catch(const LowlevelError & e)
        {
            error = e.explain;
        }
        catch(const std::exception & e)
        {
            error = e.what();
        }
        if(!errors.str().empty())
            error += " (" + errors.str() + ")";
        gArch.reset();
        return false;
    }

    bool Decompile(uint64_t address, const std::string & mode, std::string & text, std::string & error)
    {
        if(gTarget.empty())
        {
            error = "no image loaded";
            return false;
        }
        if((!gArch || gDirty) && !Build(error))
            return false;
        try
        {
            Address entry(gArch->getDefaultCodeSpace(), address);
            Scope* global = gArch->symboltab->getGlobalScope();
            Funcdata* fd = global->findFunction(entry);
            if(!fd)
            {
                auto it = gSymbols.find(address);
                const std::string name = it != gSymbols.end() ? Identifier(it->second) : "sub_" + Hex(address);
                fd = global->addFunction(entry, global->makeNameUnique(name))->getFunction();
            }
            if(fd->isProcStarted())
                fd->clear();
            TrackEntryRegisters(entry);
            fd->followFlow(Address(entry.getSpace(), 0), Address(entry.getSpace(), entry.getSpace()->getHighest()));
            if(fd->hasNoCode())
            {
                error = "no code at " + Hex(address);
                return false;
            }
            auto action = gArch->allacts.getCurrent();
            action->reset(*fd);
            const int4 result = action->perform(*fd);
            if(result < 0)
            {
                std::ostringstream state;
                action->printState(state);
                error = "the decompiler stopped: " + state.str();
                return false;
            }
            std::ostringstream out;
            if(mode == "raw")
                fd->printRaw(out);
            else
            {
                gArch->print->setOutputStream(&out);
                gArch->print->setMarkup(mode == "xml");
                gArch->print->docFunction(fd);
                gArch->print->setMarkup(false);
            }
            text = out.str();
            return true;
        }
        catch(const LowlevelError & e)
        {
            error = e.explain;
        }
        catch(const std::exception & e)
        {
            error = e.what();
        }
        return false;
    }

    bool Map(std::istringstream & args, std::string & error)
    {
        std::string a, s, ro, off, fsize;
        args >> a >> s >> ro >> off >> fsize;
        std::string path;
        std::getline(args, path);
        while(!path.empty() && path.front() == ' ')
            path.erase(0, 1);
        Segment seg;
        seg.address = std::stoull(a, nullptr, 16);
        seg.size = std::stoull(s, nullptr, 16);
        seg.readOnly = ro == "1";
        const uint64_t offset = std::stoull(off, nullptr, 16);
        const uint64_t count = std::min(std::stoull(fsize, nullptr, 16), seg.size);
        if(count)
        {
            std::ifstream f(path, std::ios::binary);
            if(!f)
            {
                error = "cannot open " + path;
                return false;
            }
            f.seekg((std::streamoff)offset);
            seg.data.resize((size_t)count);
            f.read(reinterpret_cast<char*>(seg.data.data()), (std::streamsize)count);
            seg.data.resize((size_t)f.gcount());
        }
        gSegments.push_back(std::move(seg));
        gDirty = true;
        return true;
    }
}

int main(int argc, char** argv)
{
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    if(argc < 2)
    {
        std::cerr << "usage: sextant-decomp <specs folder>\n";
        return 2;
    }
    try
    {
        // every processor folder of the specs folder (specs\<processor>\*.ldefs, *.sla ...)
        std::vector<std::string> paths;
        std::vector<std::string> dirs;
        FileManage::directoryList(dirs, argv[1]);
        for(auto & d : dirs)
            paths.push_back(d);
        paths.push_back(argv[1]);
        startDecompilerLibrary(paths);
    }
    catch(const LowlevelError & e)
    {
        std::cerr << "cannot start Ghidra's decompiler: " << e.explain << "\n";
        return 1;
    }
    std::string line;
    while(std::getline(std::cin, line))
    {
        if(!line.empty() && line.back() == '\r')
            line.pop_back();
        std::istringstream args(line);
        std::string command;
        args >> command;
        std::string error, text;
        if(command == "quit")
            break;
        else if(command == "load")
        {
            std::string target;
            args >> target;
            bool ok = Load(target, error);
            Reply(ok, ok ? target : error);
        }
        else if(command == "map")
        {
            bool ok = Map(args, error);
            Reply(ok, error);
        }
        else if(command == "sym")
        {
            std::string a, name;
            args >> a;
            std::getline(args, name);
            while(!name.empty() && name.front() == ' ')
                name.erase(0, 1);
            gSymbols[std::stoull(a, nullptr, 16)] = name;
            Reply(true, "");
        }
        else if(command == "poke")
        {
            std::string a, hex;
            args >> a >> hex;
            std::vector<uint8_t> bytes;
            for(size_t i = 0; i + 1 < hex.size(); i += 2)
                bytes.push_back((uint8_t)std::stoul(hex.substr(i, 2), nullptr, 16));
            gPokes[std::stoull(a, nullptr, 16)] = bytes;
            gDirty = true;
            Reply(true, "");
        }
        else if(command == "context")
        {
            // context <variable> <value> <start> <end>: the variable's value over [start, end)
            ContextRange c;
            std::string v, a, b;
            args >> c.name >> v >> a >> b;
            c.value = (uint32_t)std::stoul(v, nullptr, 16);
            c.start = std::stoull(a, nullptr, 16);
            c.end = std::stoull(b, nullptr, 16);
            gContexts.push_back(c);
            gDirty = true;
            Reply(true, "");
        }
        else if(command == "data")
        {
            // data <address> <size> <kind> <name>
            std::string a, n, kind, name;
            args >> a >> n >> kind;
            std::getline(args, name);
            while(!name.empty() && name.front() == ' ')
                name.erase(0, 1);
            gData[std::stoull(a, nullptr, 16)] = DataSymbol{std::stoull(n, nullptr, 16), kind.empty() ? 'u' : kind[0], name};
            gDirty = true;
            Reply(true, "");
        }
        else if(command == "constant")
        {
            // constant <address> <size>: read-only for the decompiler although the segment is writable
            std::string a, n;
            args >> a >> n;
            gConstant.emplace_back(std::stoull(a, nullptr, 16), std::stoull(n, nullptr, 16));
            gDirty = true;
            Reply(true, "");
        }
        else if(command == "entryreg")
        {
            // entryreg <register>: the register holds the function's address when it starts
            std::string name;
            args >> name;
            gEntryRegisters.push_back(name);
            Reply(true, "");
        }
        else if(command == "decompile")
        {
            std::string a, mode;
            args >> a >> mode;
            bool ok = Decompile(std::stoull(a, nullptr, 16), mode, text, error);
            Reply(ok, ok ? text : error);
        }
        else if(!command.empty())
            Reply(false, "unknown command " + command);
    }
    return 0;
}
