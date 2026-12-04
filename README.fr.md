# Sextant

*[English](README.md)*

Sextant est un désassembleur, décompilateur et débogueur interactif pour Windows. Il ouvre les fichiers PE, ELF et
Mach-O (ou des images brutes), trouve les fonctions, affiche le listing, le graphe de flot de contrôle et le
pseudo-code C de chaque fonction, nomme les fonctions de bibliothèque qu'il reconnaît, type les appels aux fonctions
système, débogue les programmes Windows et, via le protocole GDB, les programmes Linux et d'autres processeurs. Vos
noms, commentaires, types et patchs sont gardés dans un fichier projet à côté du binaire. Tout est aussi accessible
en ligne de commande et depuis Python.

Il repose sur des composants ouverts : les descriptions de processeurs SLEIGH de Ghidra (via
[pypcode](https://github.com/angr/pypcode)) pour le désassemblage, le décompilateur de Ghidra (C++, compilé ici en
petit serveur), [LIEF](https://lief.re) pour les formats de fichiers et Qt (PySide6) pour la fenêtre.

## Ce qu'il fait

| | |
|---|---|
| **Formats** | PE (x86, x64, ARM, ARM64), ELF (exécutables, bibliothèques partagées, relocations comme imports), Mach-O (x86-64, ARM64), images brutes à n'importe quelle adresse |
| **Processeurs** | tous les langages SLEIGH : x86/x64, ARM/Thumb, AArch64, MIPS (32/64, deux boutismes), PowerPC (32/64), RISC-V, SPARC, 68k, AVR, 8051 et d'autres (`sextant --languages`) |
| **Analyse** | descente récursive depuis les points d'entrée, exports, symboles (ELF, Mach-O, table COFF des programmes MinGW) et tables d'exceptions ; appels terminaux ; fonctions sans retour ; tables de saut ; thunks d'imports ; fonctions Thumb ; delay slots ; retours conditionnels (blocs IT ARM) ; points d'entrée locaux PowerPC64 ; code i386 indépendant de la position ; chaînes ASCII et UTF-16 ; références croisées |
| **Types** | déclarations C (struct, union, enum, typedef, pointeurs de fonction, champs de bits, `#pragma pack`, `__attribute__((packed))`) disposées selon le modèle de données du binaire ; types sur les données (structures affichées champ par champ dans le listing) et prototypes de fonctions |
| **Prototypes système** | 14 700 fonctions Windows (x64 ; 9 700 en 32 bits) avec leurs 17 700 types, et 2 900 fonctions de la bibliothèque C et POSIX, tirées des en-têtes MinGW-w64 et glibc : les imports et les fonctions de bibliothèque reconnues reçoivent leur prototype dans le listing et le décompilateur (`hFile = CreateFileW(L"...", 0x80000000, 1, (LPSECURITY_ATTRIBUTES)0x0, 3, 0x80, (HANDLE)0x0)`) |
| **Signatures** | 37 600 signatures fournies pour des bibliothèques courantes (voir plus bas) ; fichiers `.sxsig` produits à partir de bibliothèques statiques (`.a`, `.lib`, `.o`, `.obj`, dont les relocations indiquent ce que l'édition de liens change) ou de binaires qui ont des noms ; fonctions reconnues dans des binaires sans symboles, y compris celles que l'analyse n'avait pas trouvées |
| **Décompilateur** | celui de Ghidra, avec les noms des fonctions, imports, variables globales et chaînes, les types et prototypes ; constantes lues dans la mémoire en lecture seule et RELRO/GOT ; `t9` (MIPS) et `r12` (PowerPC64) connus à l'entrée |
| **Listing** | segments, en-têtes de fonctions, étiquettes, instructions avec les noms dans leurs opérandes, commentaires de références croisées, chaînes, pointeurs (imports avec leur prototype), données typées, octets non définis |
| **Graphe** | blocs de base disposés en couches, arêtes orthogonales qui contournent les blocs, branches vraie/fausse en vert/rouge, arêtes arrière sur le côté |
| **Projet** | noms, commentaires (fin de ligne, répétables, avant, de fonction), fonctions créées/supprimées, types, prototypes, signets, points d'arrêt, patchs d'octets ; enregistrés dans `<binaire>.sxdb` (SQLite), seulement dès qu'on modifie quelque chose |
| **Débogueur** | programmes Windows 64 et 32 bits (WOW64) : lancement ou attache, points d'arrêt (int3, et matériels sur exécution, écriture ou accès), step into, step over, exécution jusqu'au curseur, registres (modifiables), pile, modules, threads, mémoire. Programmes Linux et autres processeurs via le protocole GDB Remote Serial Protocol : gdbserver (lancé dans WSL pour les programmes Linux x86), QEMU en mode utilisateur (tout processeur qu'il émule), ou tout serveur GDB (`hôte:port` : une autre machine, une carte, QEMU en mode système). Le listing suit le processus (ASLR et exécutables indépendants de la position pris en compte) |
| **Scripts** | une API Python (`Program`), une console dans la fenêtre, `sextant script` en ligne de commande |

## Installation

**Avec l'installeur** : téléchargez `sextant-<version>-setup.exe` depuis les
[releases](https://github.com/EGKrb/sextant/releases) et lancez-le. Il installe pour tous les utilisateurs
(Program Files, droits administrateur) ou pour vous seul (sans droits administrateur), ajoute une entrée au menu
Démarrer, un raccourci sur le bureau en option et *Open with Sextant* dans l'Explorateur. Rien d'autre n'est
nécessaire : Python, Qt et le décompilateur sont inclus. Le dossier d'installation contient `sextant-gui.exe` (la
fenêtre) et `sextant.exe` (la ligne de commande).

```
sextant-0.5.0-setup.exe /S /CurrentUser /D=C:\Outils\Sextant      (installation silencieuse)
```

**Avec Python** : téléchargez `sextant-<version>-win64.zip`, extrayez-le, puis avec Python 3.10 ou plus récent :

```
pip install -r requirements.txt
sextant.cmd gui programme.exe
```

**Depuis les sources**, Python 3.10 ou plus récent :

```
python -m venv .venv
.venv\Scripts\pip install pypcode lief PySide6
powershell -ExecutionPolicy Bypass -File build.ps1
```

`build.ps1` demande Visual Studio 2022 (outils C++), CMake et Ninja ; il produit `build\sextant-decomp.exe` et les
spécifications de processeurs compilées dans `build\specs` (Sextant les trouve là, ou via `SEXTANT_DECOMP` et
`SEXTANT_SPECS` ; sans eux tout fonctionne sauf la décompilation). `packaging\make_setup.ps1` construit ensuite
l'installeur (PyInstaller et NSIS).

## Utilisation

La fenêtre : `sextant-gui.exe programme.exe` (ou `python -m sextant gui programme.exe`).

| Touche | Action |
|---|---|
| `G` | aller à une adresse ou un nom |
| `Échap` / `Ctrl+Entrée` | précédent / suivant |
| `Espace` | listing / graphe |
| `F5` | pseudo-code de la fonction courante |
| `N` | renommer |
| `;` / `:` | commentaire / commentaire répétable |
| `X` | références croisées vers l'élément |
| `P` / `Suppr` | créer / supprimer une fonction |
| `Y` | type de la donnée ici, ou prototype de la fonction ici |
| `U` | retirer le type de la donnée ici |
| `Alt+T` / `Alt+B` | chercher du texte / des octets |
| `Alt+M` | signet |
| `Alt+F7` | lancer un script Python |
| `F9` | lancer le programme sous le débogueur / continuer |
| `F2` | point d'arrêt ici (menu Debugger : points d'arrêt matériels) |
| `F7` / `F8` / `F4` | step into / step over / exécuter jusqu'au curseur |
| `Ctrl+F2` | terminer le processus |

Un double-clic sur un nom dans le listing, le graphe ou le pseudo-code le suit. *File > Apply Sextant's signatures*
nomme les fonctions de bibliothèque ; le panneau **Local types** contient les déclarations C du projet.

`F9` sur un programme Linux le lance sous gdbserver dans WSL (programmes x86 ; Sextant récupère gdbserver dans votre
dossier WSL s'il manque) ou sous QEMU en mode utilisateur pour les autres processeurs (`qemu-<cpu>` dans le PATH, ou
le dossier indiqué par `SEXTANT_QEMU`). *Debugger > Remote debugging* se connecte à n'importe quel serveur GDB.

La ligne de commande (`sextant.exe`, ou `python -m sextant`) :

```
sextant info programme.exe
sextant functions programme.exe
sextant disasm programme.exe main
sextant decompile programme.exe 0x140001000
sextant xrefs programme.exe CreateFileW
sextant rename programme.exe 0x140001000 parse_options
sextant decompile firmware.bin 0x8000100 --language ARM:LE:32:v8 --base 0x8000000
sextant sigapply sans-symboles.exe --bundled
sextant sigmake mabib.sxsig mabib.lib --name mabib
sextant sigapply sans-symboles.exe mabib.sxsig
sextant types programme.exe --add structs.h
sextant settype programme.exe 0x140020000 "struct config"
sextant prototype programme.exe 0x140001000 "int parse_options(int argc, char **argv)"
sextant debug programme.exe -b parse_options --hw w:0x140020000:4 --regs
sextant debug programme.elf -b main                     (gdbserver dans WSL)
sextant debug firmware.elf --qemu qemu-aarch64 -b main
sextant debug programme.elf --remote 192.168.1.20:2345 -b main
```

Python :

```python
from sextant import Program

p = Program.open("programme.exe")
p.apply_bundled_signatures()
for f in p.functions():
    print(hex(f.start), p.name_of(f.start), p.prototype(f.start))
p.set_name(0x140001000, "parse_options")
p.add_local_types("struct config { int version; char name[32]; struct config *next; };")
p.set_data_type(0x140020000, "struct config")
p.set_prototype(0x140001000, "int parse_options(int argc, char **argv)")
print(p.decompile(0x140001000))

from sextant.debugger import Debugger                 # programmes Windows
d = Debugger.launch("programme.exe")                  # s'arrête au point d'entrée
delta = d.base - p.binary.base                        # là où le système l'a chargé
d.add_breakpoint(0x140001000 + delta)
print(d.cont(), d.registers()["rcx"])
d.kill()

from sextant.remote import RemoteDebugger             # serveurs GDB
d = RemoteDebugger.connect("localhost", 1234, "AARCH64:LE:64:v8A")
```

## Données fournies

Les prototypes système viennent d'en-têtes C lus par clang (`tools/make_typelib.py`) ; la disposition de chaque
structure a été vérifiée contre celle de clang.

| Fichier | Fonctions | Source |
|---|---|---|
| `windows-x64.sxtl` | 14 708 | en-têtes MinGW-w64 (API Windows, CRT, Winsock, NT, COM, cryptographie, shell...), cible x86_64 |
| `windows-x86.sxtl` | 9 659 | les mêmes en-têtes, cible i686 (conventions d'appel comprises) |
| `libc-x86_64.sxtl` | 2 912 | en-têtes glibc (bibliothèque C, POSIX, sockets, threads, `dlfcn`, `mman`...) |

Les signatures sont produites à partir des bibliothèques statiques de ces paquets (`tools/make_bundled_sigs.py`).
Elles reconnaissent les fonctions liées statiquement depuis les mêmes compilations de ces bibliothèques ; les
programmes compilés avec le compilateur de Microsoft utilisent d'autres bibliothèques d'exécution : produisez leurs
signatures à partir des fichiers `.lib` de votre Visual Studio avec `sextant sigmake`.

| Fichier | Signatures | Bibliothèque | Licence | Produit à partir de |
|---|---|---|---|---|
| `mingw-crt-x64` | 787 | bibliothèque d'exécution C de MinGW-w64 (parties UCRT et MSVCRT, winpthreads, code de démarrage) | ZPL-2.1 / domaine public, MIT | MSYS2 CLANG64 crt 14.0.0, winpthreads 14.0.0 |
| `llvm-runtimes-x64` | 2 431 | LLVM libc++, libc++abi, libunwind, compiler-rt builtins | Apache-2.0 WITH LLVM-exception | MSYS2 CLANG64 23.1.4 |
| `openssl-x64` | 11 632 | OpenSSL libcrypto et libssl | Apache-2.0 | MSYS2 CLANG64 openssl 3.6.5 |
| `sqlite3-x64` | 2 224 | SQLite | domaine public | MSYS2 CLANG64 sqlite3 3.54.0 |
| `libxml2-x64` | 2 083 | libxml2 | MIT | MSYS2 CLANG64 libxml2 2.15.4 |
| `curl-x64` | 1 820 | libcurl | curl | MSYS2 CLANG64 curl 8.23.0 |
| `zstd-x64` | 740 | Zstandard | BSD-3-Clause | MSYS2 CLANG64 zstd 1.5.7 |
| `libiconv-x64` | 451 | GNU libiconv | LGPL-2.1-or-later | MSYS2 CLANG64 libiconv 1.19 |
| `xz-x64` | 318 | liblzma | 0BSD | MSYS2 CLANG64 xz 5.8.4 |
| `expat-x64` | 313 | Expat | MIT | MSYS2 CLANG64 expat 2.9.0 |
| `pcre2-x64` | 259 | PCRE2 (8 bits) | BSD-3-Clause WITH PCRE2-exception | MSYS2 CLANG64 pcre2 10.49 |
| `brotli-x64` | 207 | Brotli | MIT | MSYS2 CLANG64 brotli 1.2.1 |
| `zlib-x64` | 123 | zlib | Zlib | MSYS2 CLANG64 zlib 1.3.2 |
| `libffi-x64` | 47 | libffi | MIT | MSYS2 CLANG64 libffi 3.8.0 |
| `bzip2-x64` | 38 | bzip2 | bzip2-1.0.6 | MSYS2 CLANG64 bzip2 1.0.8 |
| `glibc-x86_64` | 7 000 | GNU C Library (libc, libm, libmvec, libpthread, librt, libdl, libresolv, libutil) | LGPL-2.1-or-later | Ubuntu libc6-dev 2.43 |
| `gcc-runtimes-x86_64` | 6 684 | libstdc++, libsupc++, libgcc, libgcc_eh, libatomic, libgomp, libquadmath | GPL-3.0-or-later WITH GCC-exception-3.1 | Ubuntu GCC 15.2.0 |
| `pcre2-x86_64` | 279 | PCRE2 (8 bits) | BSD-3-Clause WITH PCRE2-exception | Ubuntu libpcre2-dev 10.46 |
| `zlib-x86_64` | 122 | zlib | Zlib | Ubuntu zlib1g-dev 1.3.1 |
| `libffi-x86_64` | 67 | libffi | MIT | Ubuntu libffi-dev 3.5.2 |

`sextant/data/sigs/index.json` donne la même liste avec les versions exactes des paquets.

## Fonctionnement

- `sextant/loader.py` projette le fichier en segments et relève points d'entrée, symboles, imports et exports.
- `sextant/disasm.py` décode les instructions avec SLEIGH et lit leur p-code pour les classer (sauts, appels,
  retours, formes conditionnelles) et trouver les adresses qu'elles référencent.
- `sextant/analysis.py` trouve les fonctions, leurs blocs de base, les références croisées et les chaînes.
- `sextant/typesys.py` analyse les déclarations C, dispose les types selon le modèle de données du binaire, et charge
  depuis les bibliothèques `.sxtl` les prototypes système dont un programme a besoin.
- `sextant/signatures.py` produit et applique les signatures de fonctions ; `sextant/objfile.py` lit les
  bibliothèques statiques et les fichiers objets (COFF, y compris /bigobj, et ELF).
- `sextant/decompiler.py` pilote `sextant-decomp` (`native/decomp_server.cpp`) : l'image, les substituts d'imports,
  les noms, les types et prototypes, les zones en lecture seule et le contexte du processeur passent par un tube et
  le décompilateur répond en C.
- `sextant/program.py` assemble le tout avec la base du projet (`sextant/db.py`) ; l'analyse est refaite à chaque
  ouverture (quelques secondes) et seules vos modifications sont stockées.
- `sextant/debugger.py` est le débogueur Windows (API de débogage Win32), `sextant/remote.py` le client du
  protocole GDB.
- `sextant/gui/` est la fenêtre ; `sextant/gui/layout.py` dispose les graphes.
- `packaging/` construit l'installeur : `make_setup.ps1` lance PyInstaller (`sextant.spec`) puis NSIS
  (`sextant.nsi`).

## Tests

```
.venv\Scripts\pip install pytest
.venv\Scripts\python -m pytest
```

`tests/samples` contient le même petit programme compilé pour treize cibles (x86, x86-64, ARM, Thumb, AArch64, MIPS
gros et petit boutiste, PowerPC, PowerPC64, RISC-V 32/64, Mach-O x86-64 et ARM64) par `tests/samples/build.sh`. Les
tests vérifient sur chacune les fonctions trouvées, les chaînes, le listing et le C décompilé, puis le fichier
projet, les images brutes, la ligne de commande et la disposition des graphes. Un programme avec une liste chaînée
(x86-64 et ARM) vérifie les types ; une petite bibliothèque liée dans deux programmes (l'un avec symboles, l'autre
sans ; x86-64, i386, AArch64) les signatures ; un programme lié statiquement à zlib (avec et sans ses symboles) les
signatures fournies ; des programmes Windows sans bibliothèque C (x64 et 32 bits) le débogueur ; des programmes
Linux sans bibliothèque C (x86-64 et AArch64) le client GDB sous QEMU et gdbserver quand ils sont installés, et un
serveur GDB écrit dans les tests le protocole partout.

## Licences

Sextant est sous licence Apache 2.0. `third_party/ghidra` contient des parties de
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) (le décompilateur et les spécifications de processeurs),
sous licence Apache 2.0 (voir `third_party/ghidra/LICENSE` et `NOTICE`). pypcode est sous licences BSD 2 clauses,
Apache 2.0 et zlib, LIEF sous Apache 2.0 et PySide6 sous LGPL v3. Les signatures fournies dérivent des bibliothèques
listées plus haut, sous leurs licences.
