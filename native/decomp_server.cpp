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
#include "coreaction.hh"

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
#include <set>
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
    std::map<uint64_t, std::string> gDataTypes;     // a global's type (typesys.encode form)
    Datatype* ParseType(const std::string & text);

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

    void ApplyPrototype(Funcdata* fd);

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
            Funcdata* made = self->addFunction(addr, makeNameUnique(Identifier(it->second)))->getFunction();
            ApplyPrototype(made);
            return made;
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
            auto typed = gDataTypes.find(address);
            if(typed != gDataTypes.end())
            {
                try
                {
                    type = ParseType(typed->second);
                }
                catch(const LowlevelError & e)
                {
                    std::cerr << "global type: " << e.explain << "\n";
                }
            }
            if(type)
                ;
            else if(d.kind == 's')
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
                Symbol* sym = global->addSymbol(global->makeNameUnique(Identifier(d.name)), type, Address(space, address),
                                                Address())->getSymbol();
                if(typed != gDataTypes.end())
                    global->setAttribute(sym, Varnode::typelock);
            }
            catch(const LowlevelError &)
            {
                // overlaps another global: left unnamed
            }
        }
    }

    // user types: the definition commands in order, the prototypes of functions, the types of globals
    std::vector<std::string> gTypeLines;
    std::map<uint64_t, std::string> gProtos;

    std::string NextToken(std::istringstream & in)
    {
        std::string t;
        if(!(in >> t))
            throw LowlevelError("type description ends too early");
        return t;
    }

    Datatype* ReadType(std::istringstream & in);

    // f <convention|-> <varargs> <count> <return> (<name> <type>)*
    void ReadPrototype(std::istringstream & in, PrototypePieces & pieces)
    {
        const std::string conv = NextToken(in);
        const int varargs = std::stoi(NextToken(in));
        const int count = std::stoi(NextToken(in));
        pieces.model = conv == "-" ? nullptr : gArch->getModel(conv);
        pieces.outtype = ReadType(in);
        for(int i = 0; i < count; ++i)
        {
            pieces.innames.push_back(NextToken(in));
            pieces.intypes.push_back(ReadType(in));
        }
        pieces.firstVarArgSlot = varargs ? count : -1;
    }

    Datatype* Sized(type_metatype meta, int4 size)
    {
        TypeFactory* types = gArch->types;
        if(size == 1 || size == 2 || size == 4 || size == 8 || (meta == TYPE_FLOAT && (size == 10 || size == 16)))
            return types->getBase(size, meta);
        return types->getTypeArray(std::max(size, 1), types->getBase(1, TYPE_UNKNOWN));
    }

    // the prefix form of typesys.encode(): i4 u8 f8 c1 w2 b1 x4 v code | p T | a N T | s/n/e/t NAME | f ...
    Datatype* ReadType(std::istringstream & in)
    {
        TypeFactory* types = gArch->types;
        const std::string t = NextToken(in);
        if(t == "v")
            return types->getTypeVoid();
        if(t == "code")
            return types->getTypeCode();
        if(t == "p")
        {
            Datatype* target = ReadType(in);
            return types->getTypePointer(types->getSizeOfPointer(), target, gArch->getDefaultDataSpace()->getWordSize());
        }
        if(t == "a")
        {
            const int4 n = std::stoi(NextToken(in));
            Datatype* elem = ReadType(in);
            return types->getTypeArray(n, elem);
        }
        if(t == "s" || t == "n" || t == "e" || t == "t")
        {
            const std::string name = NextToken(in);
            Datatype* found = types->findByName(name);
            if(found)
                return found;
            if(t == "s")
                return types->getTypeStruct(name);
            if(t == "n")
                return types->getTypeUnion(name);
            if(t == "e")
                return types->getTypeEnum(name);
            throw LowlevelError("unknown type " + name);
        }
        if(t == "f")
        {
            PrototypePieces pieces;
            ReadPrototype(in, pieces);
            if(!pieces.model)
                pieces.model = gArch->defaultfp;
            return types->getTypeCode(pieces);
        }
        const int4 size = t.size() > 1 ? std::stoi(t.substr(1)) : 1;
        switch(t[0])
        {
        case 'i': return Sized(TYPE_INT, size);
        case 'u': return Sized(TYPE_UINT, size);
        case 'f': return Sized(TYPE_FLOAT, size);
        case 'b': return types->getBase(1, TYPE_BOOL);
        case 'c': return size == 1 ? types->getTypeChar(1) : Sized(TYPE_INT, size);
        case 'w': return types->getTypeChar(size);
        case 'x': return Sized(TYPE_UNKNOWN, size);
        }
        throw LowlevelError("unknown type code " + t);
    }

    Datatype* ParseType(const std::string & text)
    {
        std::istringstream in(text);
        return ReadType(in);
    }

    void DefineTypes()
    {
        TypeFactory* types = gArch->types;
        for(auto & line : gTypeLines)
        {
            std::istringstream in(line);
            std::string command;
            in >> command;
            try
            {
                if(command == "deftype")
                {
                    const std::string kind = NextToken(in), name = NextToken(in);
                    if(kind == "union")
                        types->getTypeUnion(name);
                    else
                        types->getTypeStruct(name);
                }
                else if(command == "defenum")
                {
                    const std::string name = NextToken(in);
                    TypeEnum* e = types->getTypeEnum(name);
                    std::map<uintb, std::string> values;
                    std::string key, value;
                    while(in >> key >> value)
                        values[std::stoull(value, nullptr, 16)] = key;
                    types->setEnumValues(values, e);
                }
                else if(command == "deftypedef")
                {
                    const std::string name = NextToken(in);
                    Datatype* target = ReadType(in);
                    if(!types->findByName(name))
                        types->getTypedef(target, name, 0, 0);
                }
                else if(command == "defstruct")
                {
                    const std::string name = NextToken(in);
                    const int4 size = (int4)std::stoul(NextToken(in), nullptr, 16);
                    const int4 align = (int4)std::stoul(NextToken(in), nullptr, 16);
                    const int count = std::stoi(NextToken(in));
                    std::vector<TypeField> fields;
                    for(int i = 0; i < count; ++i)
                    {
                        const int4 offset = (int4)std::stoul(NextToken(in), nullptr, 16);
                        const std::string fname = NextToken(in);
                        fields.emplace_back(i, offset, fname, ReadType(in));
                    }
                    // the layout is given (Sextant computed it): through the decompiler's own exchange format
                    Datatype* t = types->findByName(name);
                    if(!t)
                        t = types->getTypeStruct(name);
                    if(!t->isIncomplete())
                        continue;
                    std::ostringstream xml;
                    XmlEncode encoder(xml);
                    encoder.openElement(ELEM_TYPE);
                    encoder.writeString(ATTRIB_NAME, name);
                    encoder.writeUnsignedInteger(ATTRIB_ID, t->getId());
                    encoder.writeString(ATTRIB_METATYPE, t->getMetatype() == TYPE_UNION ? "union" : "struct");
                    encoder.writeSignedInteger(ATTRIB_SIZE, size);
                    encoder.writeSignedInteger(ATTRIB_ALIGNMENT, align);
                    for(auto & f : fields)
                        f.encode(encoder);
                    encoder.closeElement(ELEM_TYPE);
                    std::istringstream source(xml.str());
                    XmlDecode decoder(gArch.get());
                    decoder.ingestStream(source);
                    types->decodeType(decoder);
                }
            }
            catch(const LowlevelError & e)
            {
                std::cerr << "type: " << e.explain << " (" << line << ")\n";
            }
        }
    }

    // the user's prototype for the function at address, if any
    void ApplyPrototype(Funcdata* fd)
    {
        auto it = gProtos.find(fd->getAddress().getOffset());
        if(it == gProtos.end())
            return;
        try
        {
            std::istringstream in(it->second);
            NextToken(in);      // "f"
            PrototypePieces pieces;
            ReadPrototype(in, pieces);
            pieces.name = fd->getName();
            fd->getFuncProto().setPieces(pieces);
        }
        catch(const LowlevelError & e)
        {
            std::cerr << "prototype: " << e.explain << "\n";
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
        gTypeLines.clear();
        gProtos.clear();
        gDataTypes.clear();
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
            DefineTypes();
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

    // ------------------------------------------------------------------------- memory accesses ---
    // How a function uses its parameters as pointers, for Sextant to recover structures and arrays:
    //   param <index> <size> <kind> <pointer 0|1>      the function's parameters (kind: p pointer, f float, i other)
    //   ret <size> <kind>                               its return value (size 0: void)
    //   access <param> <offset> <size> <load|store> <pointer 0|1> <element> <kind>
    //       a load or store at parameter + offset; element > 0: indexed (an array of elements of that size),
    //       -1: indexed in bytes (elements of an unknown size);
    //       kind: the value's (p pointer, f float, i other)
    //   link <param> <offset>                           the pointer at parameter + offset is to the same type
    //   pass <param> <offset> <callee> <argument>       parameter + offset given to a function

    char Kind(Datatype* t)
    {
        switch(t->getMetatype())
        {
        case TYPE_PTR: return 'p';
        case TYPE_FLOAT: return 'f';
        case TYPE_VOID: return 'v';
        default: return 'i';
        }
    }

    int64_t Signed(Varnode* c)
    {
        uint64_t v = c->getOffset();
        const int bits = c->getSize() * 8;
        if(bits < 64 && (v >> (bits - 1)) & 1)
            v |= ~(uint64_t)0 << bits;
        return (int64_t)v;
    }

    // a value typed as a pointer (two pointers added: neither is an index)
    bool UsedAsPointerOnly(Varnode* vn)
    {
        return vn->getHigh() && vn->getHigh()->getType()->getMetatype() == TYPE_PTR;
    }

    struct Walker
    {
        Funcdata* fd;
        std::vector<PcodeOp*> open;                      // the phi nodes being walked through
        std::vector<int64_t> links;                      // offsets whose pointer leads back to the same base

        enum { FAIL, PARAM, CYCLE };

        // vn = (a parameter) + offset [+ index * element]; CYCLE: vn = (the value of phi) + offset
        int Walk(Varnode* vn, PcodeOp* phi, int & param, int64_t & offset, int64_t & element, int depth = 0)
        {
            for(; depth < 24; ++depth)
            {
                if(vn->isInput())
                {
                    const FuncProto & proto = fd->getFuncProto();
                    for(int4 i = 0; i < proto.numParams(); ++i)
                        if(proto.getParam(i)->getAddress() == vn->getAddr())
                        {
                            param = i;
                            return PARAM;
                        }
                    return FAIL;
                }
                if(!vn->isWritten())
                    return FAIL;
                PcodeOp* op = vn->getDef();
                switch(op->code())
                {
                case CPUI_COPY:
                case CPUI_CAST:
                    vn = op->getIn(0);
                    break;
                case CPUI_PTRSUB:
                    if(!op->getIn(1)->isConstant())
                        return FAIL;
                    offset += (int64_t)op->getIn(1)->getOffset();
                    vn = op->getIn(0);
                    break;
                case CPUI_PTRADD:
                    if(op->getIn(1)->isConstant())
                        offset += Signed(op->getIn(1)) * (int64_t)op->getIn(2)->getOffset();
                    else if(element == 0)
                        element = (int64_t)op->getIn(2)->getOffset();
                    else
                        return FAIL;
                    vn = op->getIn(0);
                    break;
                case CPUI_INT_SUB:
                    if(!op->getIn(1)->isConstant())
                        return FAIL;
                    offset -= Signed(op->getIn(1));
                    vn = op->getIn(0);
                    break;
                case CPUI_INT_ADD:
                {
                    Varnode* a = op->getIn(0);
                    Varnode* b = op->getIn(1);
                    if(b->isConstant() || a->isConstant())
                    {
                        offset += Signed(b->isConstant() ? b : a);
                        vn = b->isConstant() ? a : b;
                        break;
                    }
                    // base + index * size: the side that is a multiplication (or a shift) is the index
                    Varnode* base = nullptr;
                    int64_t size = 0;
                    int64_t extra = 0;
                    for(int k = 0; k < 2 && !base; ++k)
                    {
                        // the index: (i * size) or (i << n), plus constants (i * 4 + 0x20)
                        Varnode* x = op->getIn(k);
                        int64_t add = 0;
                        while(x->isWritten() && x->getDef()->code() == CPUI_INT_ADD && x->getDef()->getIn(1)->isConstant())
                        {
                            add += Signed(x->getDef()->getIn(1));
                            x = x->getDef()->getIn(0);
                        }
                        if(!x->isWritten() || x->getDef()->numInput() != 2 || !x->getDef()->getIn(1)->isConstant())
                            continue;
                        PcodeOp* m = x->getDef();
                        if(m->code() == CPUI_INT_MULT)
                            size = (int64_t)m->getIn(1)->getOffset();
                        else if(m->code() == CPUI_INT_LEFT && m->getIn(1)->getOffset() < 16)
                            size = (int64_t)1 << m->getIn(1)->getOffset();
                        else
                            continue;
                        base = op->getIn(1 - k);
                        extra = add;
                    }
                    offset += extra;
                    if(!base && element == 0)
                    {
                        // base + index, bytes: the side that leads to a parameter is the base
                        for(int k = 0; k < 2 && !base; ++k)
                        {
                            Walker probe{fd, open};
                            int p = -1;
                            int64_t o = 0, e = 0;
                            if(probe.Walk(op->getIn(k), phi, p, o, e, depth + 1) == PARAM
                               && !UsedAsPointerOnly(op->getIn(1 - k)))
                            {
                                base = op->getIn(k);
                                size = -1;          // an index in bytes: the elements' size is not known
                            }
                        }
                    }
                    if(!base || element != 0 || size == 0 || size > 4096)
                        return FAIL;
                    element = size;
                    vn = base;
                    break;
                }
                case CPUI_MULTIEQUAL:
                    return Merge(op, phi, param, offset, element, depth);
                default:
                    return FAIL;
                }
            }
            return FAIL;
        }

        // a phi node: its inputs are the same base (a parameter + offset), a step from the phi itself (walking an
        // array), or a pointer loaded through the phi itself (walking a linked list)
        int Merge(PcodeOp* op, PcodeOp* phi, int & param, int64_t & offset, int64_t & element, int depth)
        {
            if(op == phi)
                return CYCLE;
            if(std::find(open.begin(), open.end(), op) != open.end() || open.size() > 4)
                return FAIL;
            open.push_back(op);
            int found = -1;
            int64_t base = 0, inner = 0, stride = 0;
            std::vector<int64_t> self;
            bool ok = true;
            for(int4 i = 0; i < op->numInput() && ok; ++i)
            {
                Varnode* in = op->getIn(i);
                int p = -1;
                int64_t o = 0, e = 0;
                const int r = Walk(in, op, p, o, e, depth + 1);
                if(r == PARAM)
                {
                    if(found < 0)
                    {
                        found = p;
                        base = o;
                        inner = e;
                    }
                    else if(found != p || base != o || inner != e)
                        ok = false;
                }
                else if(r == CYCLE && e == 0)
                {
                    if(o != 0 && stride != 0 && stride != o)
                        ok = false;
                    else if(o != 0)
                        stride = o;
                }
                else
                {
                    // through copies, a load from the phi itself + o: the next element of a list
                    Varnode* v = in;
                    while(v->isWritten() && (v->getDef()->code() == CPUI_COPY || v->getDef()->code() == CPUI_CAST))
                        v = v->getDef()->getIn(0);
                    int p2 = -1;
                    int64_t o2 = 0, e2 = 0;
                    if(v->isWritten() && v->getDef()->code() == CPUI_LOAD
                       && Walk(v->getDef()->getIn(1), op, p2, o2, e2, depth + 1) == CYCLE && e2 == 0)
                        self.push_back(o2);
                    else
                        ok = false;
                }
            }
            open.pop_back();
            if(!ok || found < 0)
                return FAIL;
            if(stride != 0 && (inner != 0 || element != 0 || stride < 0))
                return FAIL;
            if(base == 0 && inner == 0 && stride == 0)
                links.insert(links.end(), self.begin(), self.end());
            else if(!self.empty())
                return FAIL;
            param = found;
            offset += base;
            if(stride != 0)
                element = stride;
            else if(inner != 0)
            {
                if(element != 0)
                    return FAIL;
                element = inner;
            }
            return PARAM;
        }
    };

    bool UsedAsPointer(Varnode* vn, int depth = 0)
    {
        if(depth > 4)
            return false;
        for(auto it = vn->beginDescend(); it != vn->endDescend(); ++it)
        {
            PcodeOp* op = *it;
            switch(op->code())
            {
            case CPUI_LOAD:
            case CPUI_STORE:
                if(op->getIn(1) == vn)
                    return true;
                break;
            case CPUI_PTRSUB:
            case CPUI_PTRADD:
                if(op->getIn(0) == vn)
                    return true;
                break;
            case CPUI_INT_ADD:
            case CPUI_COPY:
            case CPUI_CAST:
            case CPUI_MULTIEQUAL:
                if(op->getOut() && UsedAsPointer(op->getOut(), depth + 1))
                    return true;
                break;
            default:
                break;
            }
        }
        return false;
    }

    void ReportAccesses(Funcdata* fd, std::ostream & out)
    {
        const FuncProto & proto = fd->getFuncProto();
        for(int4 i = 0; i < proto.numParams(); ++i)
        {
            ProtoParameter* p = proto.getParam(i);
            Datatype* t = p->getType();
            Varnode* vn = fd->findVarnodeInput(p->getSize(), p->getAddress());
            const bool ptr = t->getMetatype() == TYPE_PTR || (vn && UsedAsPointer(vn));
            out << "param " << i << " " << p->getSize() << " " << Kind(t) << " " << (ptr ? 1 : 0) << "\n";
        }
        Datatype* rt = proto.getOutputType();
        out << "ret " << (rt->getMetatype() == TYPE_VOID ? 0 : rt->getSize()) << " " << Kind(rt) << "\n";
        std::set<std::pair<int, int64_t>> links;
        for(auto it = fd->beginOpAlive(); it != fd->endOpAlive(); ++it)
        {
            PcodeOp* op = *it;
            Walker w{fd};
            int param = -1;
            int64_t offset = 0, element = 0;
            if(op->code() == CPUI_LOAD || op->code() == CPUI_STORE)
            {
                if(w.Walk(op->getIn(1), nullptr, param, offset, element) != Walker::PARAM)
                    continue;
                const bool load = op->code() == CPUI_LOAD;
                Varnode* value = load ? op->getOut() : op->getIn(2);
                const bool ptr = load ? UsedAsPointer(value) : value->getHigh()->getType()->getMetatype() == TYPE_PTR;
                out << "access " << param << " " << offset << " " << value->getSize() << " "
                    << (load ? "load" : "store") << " " << (ptr ? 1 : 0) << " " << element << " "
                    << Kind(value->getHigh()->getType()) << "\n";
                for(int64_t o : w.links)
                    links.insert({param, o});
            }
            else if(op->code() == CPUI_CALL)
            {
                FuncCallSpecs* spec = fd->getCallSpecs(op);
                if(!spec || spec->getEntryAddress().isInvalid())
                    continue;
                const uint64_t target = spec->getEntryAddress().getOffset();
                for(int4 j = 1; j < op->numInput(); ++j)
                {
                    Walker a{fd};
                    param = -1;
                    offset = element = 0;
                    if(a.Walk(op->getIn(j), nullptr, param, offset, element) == Walker::PARAM && element == 0)
                        out << "pass " << param << " " << offset << " " << Hex(target) << " " << (j - 1) << "\n";
                }
            }
        }
        for(auto & l : links)
            out << "link " << l.first << " " << l.second << "\n";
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
            ApplyPrototype(fd);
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
            if(mode == "accesses")
                ReportAccesses(fd, out);
            else if(mode == "raw")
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
        else if(command == "deftype" || command == "defenum" || command == "deftypedef" || command == "defstruct")
        {
            gTypeLines.push_back(line);
            gDirty = true;
            Reply(true, "");
        }
        else if(command == "proto" || command == "gtype")
        {
            // proto <address> <f ...>: a function's prototype; gtype <address> <type>: a global's type
            std::string a, rest;
            args >> a;
            std::getline(args, rest);
            auto & table = command == "proto" ? gProtos : gDataTypes;
            if(rest.find_first_not_of(' ') == std::string::npos)
                table.erase(std::stoull(a, nullptr, 16));
            else
                table[std::stoull(a, nullptr, 16)] = rest;
            gDirty = true;     // functions already made keep their prototype: build again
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
        else if(command == "option")
        {
            // option inlinecalls 0|1: a call's result used once, right after, inside the expression using it
            std::string name, value;
            args >> name >> value;
            if(name == "inlinecalls")
            {
                ActionMarkExplicit::inlineCallResults = value == "1";
                Reply(true, "");
            }
            else
                Reply(false, "unknown option " + name);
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
