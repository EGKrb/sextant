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
| **Signatures** | 332 000 signatures de bibliothèques courantes, en plusieurs versions chacune, pour les chaînes de compilation usuelles (MinGW-w64 avec Clang ou GCC, Windows x64 et x86 ; Linux x86-64 et ARM64 à base de glibc ; voir plus bas) ; celles du runtime Visual C++ produites sur votre machine à partir de votre Visual Studio, la première fois qu'un programme Visual C++ en a besoin ; fonctions d'autres versions reconnues à leur code similaire ; fichiers `.sxsig` produits à partir de bibliothèques statiques (`.a`, `.lib`, `.o`, `.obj`, dont les relocations indiquent ce que l'édition de liens change) ou de binaires qui ont des noms ; fonctions trouvées dans des binaires sans symboles, y compris celles que l'analyse n'avait pas trouvées |
| **Informations de type C++** | classes Visual C++ : descripteurs de type, localisateurs d'objets et tables de fonctions virtuelles nommés (`??_7bad_alloc@std@@6B@`), ce qui permet aussi de départager des fonctions qui se ressemblent |
| **Décompilateur** | celui de Ghidra, avec les noms des fonctions, imports, variables globales et chaînes, les types et prototypes ; constantes lues dans la mémoire en lecture seule et RELRO/GOT ; `t9` (MIPS) et `r12` (PowerPC64) connus à l'entrée |
| **Raffinement du pseudocode** | moins de variables temporaires : le résultat d'un appel utilisé une fois s'écrit dans l'expression qui l'utilise, appels imbriqués dans l'ordre où ils s'exécutent (`iVar1 = mix(walk(table),count_flagged(table,3));` là où Ghidra déclare trois variables) ; structures et tableaux reconstruits d'après l'usage des pointeurs, paramètres ou variables locales recevant le résultat d'un appel (`p = malloc(0x48)`, fonction qui renvoie ce qu'elle a alloué) : champs par position et taille, valeurs flottantes, pointeurs de fonctions, tableaux dans une structure, tableaux de structures, structure qui pointe sur elle-même comme une liste, structure vers laquelle pointe un champ (`strm->state` de zlib : un `deflate_state` à part, qui pointe en retour sur le `z_stream`) ; taille de la structure d'après l'allocation (malloc, calloc, HeapAlloc, operator new...) ou un memset du tout, pour que le dernier champ, s'il est un tableau, ait sa longueur, et longueur des tableaux d'après la portée de leur index (`i & 7`, `i < 8`, un nombre donné par les appelants) ; champs nommés d'après leur usage (`next`, `prev`, `flags`, `func`, le paramètre de la fonction de bibliothèque qui reçoit la valeur comme `seconds` ou `hWnd`, `text`), `field_<position>` sinon, et `N` sur un champ dans le pseudocode le renomme. Le type va à toutes les fonctions par lesquelles passe le pointeur, appelants comme appelées, paramètres, valeurs de retour, fonctions qu'un champ contient et appelle avec lui (`it->visit = show; it->visit(it)` : `show(struct x *)`) et, pour une fonction de bibliothèque comme malloc, au prototype de cet appel seul : `param_1->field_20[param_2 & 3]`, `param_1 = param_1->next`, `(*param_1->func)(param_1)`, `sleep(param_1->seconds)`, `param_1[i].field_4`, `values[i]` ; une structure que vous donnez à un paramètre (`Y`) se propage de la même façon |
| **Listing** | segments, en-têtes de fonctions, étiquettes, instructions avec les noms dans leurs opérandes, commentaires de références croisées, chaînes, pointeurs (imports avec leur prototype), données typées, octets non définis |
| **Graphe** | blocs de base disposés en couches, arêtes orthogonales qui contournent les blocs, branches vraie/fausse en vert/rouge, arêtes arrière sur le côté |
| **Projet** | noms, commentaires (fin de ligne, répétables, avant, de fonction), fonctions créées/supprimées, types, prototypes, signets, points d'arrêt, patchs d'octets ; enregistrés dans `<binaire>.sxdb` (SQLite), seulement dès qu'on modifie quelque chose |
| **Patch diffing** | deux versions d'un programme comparées : fonctions appariées par étapes (nom, octets, code sans les adresses, chaînes et imports, structure, graphe d'appels, ordre des adresses, code similaire), chaque paire identique ou modifiée avec sa similarité ; pour une fonction modifiée, ses blocs de base (identiques, modifiés, ajoutés, supprimés), ses instructions côte à côte et le diff de son C décompilé ; fonctions ajoutées et supprimées ; noms, commentaires et prototypes de l'ancienne version reportés sur la nouvelle ; un rapport HTML à partager |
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

**Sans installer** : téléchargez `sextant-<version>-portable.zip` et extrayez-le où vous voulez : les mêmes
programmes que l'installeur, dans un dossier `Sextant` ([Fathom](https://github.com/EGKrb/Fathom) l'embarque pour ses
commandes `sextant.*`).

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
| `N` | renommer (sur un champ dans le pseudocode : le champ de la structure) |
| `;` / `:` | commentaire / commentaire répétable |
| `X` | références croisées vers l'élément |
| `P` / `Suppr` | créer / supprimer une fonction |
| `Y` | type de la donnée ici, ou prototype de la fonction ici (une structure donnée à un paramètre va aux fonctions par lesquelles passe le pointeur) |
| `Ctrl+Shift+S` | reconstruire les structures et tableaux des paramètres pointeurs de la fonction |
| *View > Inline call results* | le résultat d'un appel dans l'expression qui l'utilise (coché), ou une variable pour chacun (comme Ghidra) |
| `U` | retirer le type de la donnée ici |
| `Alt+T` / `Alt+B` | chercher du texte / des octets |
| `Alt+M` | signet |
| `Alt+F7` | lancer un script Python |
| `F9` | lancer le programme sous le débogueur / continuer |
| *File > Compare with a newer / older version* | patch diffing : la fenêtre de comparaison (fonctions, instructions côte à côte, les deux graphes colorés, diff du C, rapport HTML, noms vers la nouvelle version) |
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
sextant functions programme.exe --json
sextant gui programme.exe --goto parse_options
sextant disasm programme.exe main
sextant decompile programme.exe 0x140001000
sextant decompile programme.exe 0x140001000 --no-inline
sextant refine programme.exe parse_options --show
sextant refine programme.exe --all                      (zlib : 147 fonctions, 78 structures, 12 s)
sextant field programme.exe auto_parse_options_1 field_8 next
sextant xrefs programme.exe CreateFileW
sextant rename programme.exe 0x140001000 parse_options
sextant decompile firmware.bin 0x8000100 --language ARM:LE:32:v8 --base 0x8000000
sextant sigapply sans-symboles.exe --bundled
sextant sigmsvc
sextant sigupdate
sextant sigmake mabib.sxsig mabib.lib --name mabib
sextant sigapply sans-symboles.exe mabib.sxsig
sextant types programme.exe --add structs.h
sextant settype programme.exe 0x140020000 "struct config"
sextant prototype programme.exe 0x140001000 "int parse_options(int argc, char **argv)"
sextant diff ancien.dll nouveau.dll --html rapport.html
sextant diff ancien.dll nouveau.dll -f parse_options
sextant diff ancien.dll nouveau.dll --port --db-old ancien.dll.sxdb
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

from sextant import refine                            # structures et tableaux des paramètres pointeurs
rec = refine.recover(p, 0x140001000)                  # cette fonction et celles où passent les pointeurs
print(rec.types, rec.prototypes)

from sextant import diff                              # patch diffing
d = diff.compare(Program.open("v1.dll"), Program.open("v2.dll"))
for m in d.changed():
    print(f"{m.similarity:.0%}", m.old_name, m.new_name)
print("\n".join(d.c_diff(d.changed()[0])))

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

### Signatures de bibliothèques

Le paquet de signatures est publié à part des sources (il est trop gros pour git), dans les
[releases `signatures-…`](https://github.com/EGKrb/sextant/releases?q=signatures) : l'installeur et l'archive de
release le contiennent, `sextant sigupdate` (ou *File > Download library signatures*) le télécharge. Son
`SOURCES.md` liste chaque paquet et chaque version dont il est issu, avec leur licence. `tools/fetch_libraries.py` et
`tools/make_bundled_sigs.py --pack` le refont.

| Chaîne de compilation | Bibliothèques | Versions |
|---|---|---|
| Windows x64, Clang (MSYS2 CLANG64) | runtime MinGW-w64, LLVM libc++/libunwind/compiler-rt, OpenSSL, SQLite, curl, libxml2, zstd, xz, bzip2, zlib, Expat, PCRE2, Brotli, libffi, libiconv | 2 à 3 par bibliothèque |
| Windows x64, GCC (MSYS2 UCRT64 et MINGW64) | les mêmes, avec les runtimes GCC (libstdc++, libgcc, libgomp...) au lieu de ceux de LLVM | 2 à 3 par bibliothèque |
| Windows x86, GCC (MSYS2 MINGW32) | les mêmes que GCC x64 | 2 à 3 par bibliothèque |
| Linux x86-64 (paquets Ubuntu) | glibc 2.23 à 2.44, runtimes de GCC 9 à 15, OpenSSL, SQLite, zstd, xz, bzip2, zlib, Expat, PCRE2, libffi | jusqu'à 9 (glibc) |
| Linux ARM64 (paquets Debian) | les mêmes que Linux x86-64 | 3 à 5 |

Sextant choisit les fichiers adaptés au binaire : son processeur et sa plateforme, et la chaîne de compilation que
son fichier désigne (l'éditeur de liens de Microsoft laisse un en-tête « Rich » ; GCC garde `.eh_frame` ; le
runtime C qu'il importe).

**Visual C++.** Les bibliothèques d'exécution de Microsoft ne sont pas redistribuables, leurs signatures ne sont donc
pas dans le paquet : Sextant les produit sur votre machine, à partir de chaque Visual Studio ou Build Tools installé
(chaque toolset MSVC et chaque architecture : `libcmt`, `libvcruntime`, `libcpmt`, `libconcrt`, `msvcrt`, `msvcprt`,
les versions de débogage, et l'Universal CRT du SDK Windows), la première fois qu'un programme compilé avec Visual
C++ en a besoin (une vingtaine de secondes par toolset ; `sextant sigmsvc` le fait d'avance). Elles vont dans
`%LOCALAPPDATA%\Sextant\sigs`. Sur un programme de test lié statiquement (`/MT`), 434 des 581 fonctions du runtime en x64
et 473 des 647 en x86 reçoivent leur nom, sans erreur ; le reste est surtout fait de fonctions de quelques octets ou
de fonctions fusionnées par l'éditeur de liens.

**Autres versions.** Une signature correspond à une fonction octet pour octet (hors octets modifiés par l'édition de
liens). Pour une version de bibliothèque absente du paquet, Sextant compare aussi la suite des instructions : une
fonction dont le code est identique à au moins 80 % à celui d'une signature, et ne ressemble à aucune autre, reçoit
son nom, avec le commentaire *similar code, NN%*. Un programme lié à zlib 1.3.1, avec les seules signatures de zlib
1.3.2 : 14 fonctions reconnues à leurs octets, 48 avec le code similaire, aucune fausse.

## Fonctionnement

- `sextant/loader.py` projette le fichier en segments et relève points d'entrée, symboles, imports et exports.
- `sextant/disasm.py` décode les instructions avec SLEIGH et lit leur p-code pour les classer (sauts, appels,
  retours, formes conditionnelles) et trouver les adresses qu'elles référencent.
- `sextant/analysis.py` trouve les fonctions, leurs blocs de base, les références croisées et les chaînes.
- `sextant/typesys.py` analyse les déclarations C, dispose les types selon le modèle de données du binaire, et charge
  depuis les bibliothèques `.sxtl` les prototypes système dont un programme a besoin.
- `sextant/signatures.py` produit et applique les signatures de fonctions (octets, appels, tables de fonctions
  virtuelles, code similaire) ; `sextant/objfile.py` lit les bibliothèques statiques et les fichiers objets (COFF, y
  compris /bigobj, et ELF) ; `sextant/msvc.py` produit les signatures du runtime Visual C++ à partir du Visual
  Studio installé.
- `sextant/decompiler.py` pilote `sextant-decomp` (`native/decomp_server.cpp`) : l'image, les substituts d'imports,
  les noms, les types et prototypes, les zones en lecture seule et le contexte du processeur passent par un tube et
  le décompilateur répond en C.
- `sextant/refine.py` reconstruit structures et tableaux : le décompilateur rapporte chaque lecture et écriture
  faite à travers un pointeur venu d'un paramètre ou du résultat d'un appel (position, taille, indexée ou non et
  jusqu'où, parcourue comme une liste), les appels avec leurs arguments constants, et où vont pointeurs et valeurs
  lues (arguments, valeur de retour, appels indirects) (`decompile <adresse> accesses`) ; les endroits qui
  reçoivent le même pointeur, d'appel en appel et de retour en retour, forment une structure, ajoutée aux types
  locaux, aux prototypes des fonctions et, pour une fonction de bibliothèque, au prototype de l'appel seul
  (`callproto`, la substitution par appel de Ghidra). Les appelées
  sans prototype en reçoivent un provisoire, tiré de leur propre décompilation, pour qu'un pointeur transmis tel
  quel soit vu. L'écriture des résultats d'appels dans les expressions vient d'une modification de
  `ActionMarkExplicit` dans Ghidra (voir `third_party/ghidra/NOTICE`).
- `sextant/program.py` assemble le tout avec la base du projet (`sextant/db.py`) ; l'analyse est refaite à chaque
  ouverture (quelques secondes) et seules vos modifications sont stockées.
- `sextant/diff.py` compare deux versions d'un programme (appariement, diff des blocs, des instructions et du C,
  report des noms, rapport HTML).
- `sextant/debugger.py` est le débogueur Windows (API de débogage Win32), `sextant/remote.py` le client du
  protocole GDB.
- `sextant/gui/` est la fenêtre ; `sextant/gui/layout.py` dispose les graphes.
- `tools/fetch_libraries.py` télécharge les bibliothèques du paquet de signatures, `tools/make_bundled_sigs.py` le
  produit.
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
signatures fournies ; un programme lié à zlib 1.3.1 avec des signatures de zlib 1.3.2 la reconnaissance du code
similaire ; des programmes Visual C++ (x64 et x86, `/MT`, avec la map de l'éditeur de liens) les informations de
type et les signatures Visual C++ ; deux versions d'un programme (un bogue corrigé, une constante changée, une fonction supprimée et une
ajoutée ; Linux avec symboles, Windows sans) et deux versions de zlib le patch diffing ; un programme dont la structure n'est atteinte que par des pointeurs
(champs, tableau intérieur, liste, tableau de structures, appels dont le résultat sert une fois) le raffinement du
pseudocode ; un programme qui alloue une structure avec malloc et la renvoie (liste, pointeur de fonction, drapeaux,
valeur donnée à une fonction de bibliothèque, tableau en dernier champ) les structures issues d'appels, leur taille
et les noms des champs ; des programmes Windows sans
bibliothèque C (x64 et 32 bits) le débogueur ; des programmes
Linux sans bibliothèque C (x86-64 et AArch64) le client GDB sous QEMU et gdbserver quand ils sont installés, et un
serveur GDB écrit dans les tests le protocole partout.

## Licences

Sextant est sous licence Apache 2.0. `third_party/ghidra` contient des parties de
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) (le décompilateur et les spécifications de processeurs),
sous licence Apache 2.0 (voir `third_party/ghidra/LICENSE` et `NOTICE`). pypcode est sous licences BSD 2 clauses,
Apache 2.0 et zlib, LIEF sous Apache 2.0 et PySide6 sous LGPL v3. Les signatures fournies dérivent des bibliothèques
listées plus haut, sous leurs licences.
