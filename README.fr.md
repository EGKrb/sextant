# Sextant

*[English](README.md)*

Sextant est un désassembleur et décompilateur interactif pour Windows. Il ouvre les fichiers PE, ELF et Mach-O (ou
des images brutes), trouve les fonctions, affiche le listing, le graphe de flot de contrôle et le pseudo-code C de
chaque fonction, et garde vos noms, commentaires et patchs dans un fichier projet à côté du binaire. Tout est aussi
accessible en ligne de commande et depuis Python.

Il repose sur des composants ouverts : les descriptions de processeurs SLEIGH de Ghidra (via
[pypcode](https://github.com/angr/pypcode)) pour le désassemblage, le décompilateur de Ghidra (C++, compilé ici en
petit serveur), [LIEF](https://lief.re) pour les formats de fichiers et Qt (PySide6) pour la fenêtre.

## Ce qu'il fait

| | |
|---|---|
| **Formats** | PE (x86, x64, ARM, ARM64), ELF (exécutables, bibliothèques partagées, relocations comme imports), Mach-O (x86-64, ARM64), images brutes à n'importe quelle adresse |
| **Processeurs** | tous les langages SLEIGH : x86/x64, ARM/Thumb, AArch64, MIPS (32/64, deux boutismes), PowerPC (32/64), RISC-V, SPARC, 68k, AVR, 8051 et d'autres (`sextant --languages`) |
| **Analyse** | descente récursive depuis les points d'entrée, exports, symboles et tables d'exceptions ; appels terminaux ; fonctions sans retour ; tables de saut ; thunks d'imports ; fonctions Thumb ; delay slots ; retours conditionnels (blocs IT ARM) ; points d'entrée locaux PowerPC64 ; chaînes ASCII et UTF-16 ; références croisées |
| **Types** | déclarations C (struct, union, enum, typedef, pointeurs de fonction, champs de bits, `#pragma pack`, `__attribute__((packed))`) disposées selon le modèle de données du binaire ; typedefs usuels du C et de Windows intégrés ; types sur les données (structures affichées champ par champ dans le listing) et prototypes de fonctions, utilisés tous deux par le décompilateur |
| **Signatures** | fichiers `.sxsig` produits à partir de binaires qui ont des noms ; ils nomment les mêmes fonctions de bibliothèque dans des binaires sans symboles (octets dépendant de l'édition de liens masqués, fonctions appelées comparées, prototypes transmis) |
| **Décompilateur** | celui de Ghidra, avec les noms des fonctions, imports, variables globales et chaînes, vos types et prototypes ; constantes lues dans la mémoire en lecture seule et RELRO/GOT ; `t9` (MIPS) et `r12` (PowerPC64) connus à l'entrée |
| **Listing** | segments, en-têtes de fonctions, étiquettes, instructions avec les noms dans leurs opérandes, commentaires de références croisées, chaînes, pointeurs, octets non définis |
| **Graphe** | blocs de base disposés en couches, arêtes orthogonales qui contournent les blocs, branches vraie/fausse en vert/rouge, arêtes arrière sur le côté |
| **Projet** | noms, commentaires (fin de ligne, répétables, avant, de fonction), fonctions créées/supprimées, prototypes, signets, patchs d'octets ; enregistrés dans `<binaire>.sxdb` (SQLite), seulement dès qu'on modifie quelque chose |
| **Débogueur** | programmes Windows 64 et 32 bits (WOW64) : lancement ou attache, points d'arrêt (int3, et matériels sur exécution, écriture ou accès), step into, step over, exécution jusqu'au curseur, registres (modifiables), pile, modules, threads, mémoire ; le listing suit le processus (ASLR pris en compte) et garde les points d'arrêt dans le projet |
| **Scripts** | une API Python (`Program`), une console dans la fenêtre, `sextant script` en ligne de commande |

Sextant ne fournit pas de fichiers de signatures tout faits (vous les produisez à partir de vos propres binaires),
n'a pas de prototypes pour les API système au-delà des typedefs usuels, et ne débogue que des programmes Windows
(pas de débogage distant ni Linux).

## Installation

**Depuis une release** : téléchargez `sextant-<version>-win64.zip` depuis les
[releases](https://github.com/EGKrb/sextant/releases), extrayez-le, puis avec Python 3.10 ou plus récent :

```
pip install -r requirements.txt
sextant.cmd gui programme.exe
```

L'archive contient le décompilateur déjà compilé (`bin\sextant-decomp.exe`) et les spécifications de processeurs.

**Depuis les sources**, Python 3.10 ou plus récent :

```
python -m venv .venv
.venv\Scripts\pip install pypcode lief PySide6
```

Le décompilateur est du code natif. Compilez-le une fois avec Visual Studio 2022 (outils C++), CMake et Ninja :

```
powershell -ExecutionPolicy Bypass -File build.ps1
```

Cela produit `build\sextant-decomp.exe` et les spécifications de processeurs compilées dans `build\specs`. Sextant
les trouve là (ou via `SEXTANT_DECOMP` et `SEXTANT_SPECS`). Sans eux, tout fonctionne sauf la décompilation.

## Utilisation

La fenêtre :

```
python -m sextant gui programme.exe
```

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

Un double-clic sur un nom dans le listing, le graphe ou le pseudo-code le suit.

La ligne de commande :

```
python -m sextant info programme.exe
python -m sextant functions programme.exe
python -m sextant disasm programme.exe main
python -m sextant decompile programme.exe 0x140001000
python -m sextant xrefs programme.exe CreateFileW
python -m sextant rename programme.exe 0x140001000 parse_options
python -m sextant decompile firmware.bin 0x8000100 --language ARM:LE:32:v8 --base 0x8000000
python -m sextant sigmake zlib.sxsig zlib-avec-symboles.dll --name zlib
python -m sextant sigapply sans-symboles.exe zlib.sxsig
python -m sextant debug programme.exe -b parse_options --hw w:0x140020000:4 --regs
python -m sextant types programme.exe --add structs.h
python -m sextant settype programme.exe 0x140020000 "struct config"
python -m sextant prototype programme.exe 0x140001000 "int parse_options(int argc, char **argv)"
```

Le panneau **Local types** de la fenêtre contient les déclarations C du projet : modifiez-les, *Apply*, puis `Y`
sur une adresse type la donnée qui s'y trouve (`struct config`, `char[16]`, `DWORD *`) et `Y` dans une fonction
fixe son prototype.

Python :

```python
from sextant import Program

p = Program.open("programme.exe")
for f in p.functions():
    print(hex(f.start), p.name_of(f.start))
p.set_name(0x140001000, "parse_options")
p.set_comment(0x140001010, "longueur de l'argument")
p.add_local_types("struct config { int version; char name[32]; struct config *next; };")
p.set_data_type(0x140020000, "struct config")
p.set_prototype(0x140001000, "int parse_options(int argc, char **argv)")
print(p.decompile(0x140001000))
for frm, kind in p.xrefs_to(p.address_of("CreateFileW")):
    print(kind, p.describe(frm))

from sextant.debugger import Debugger
d = Debugger.launch("programme.exe")            # s'arrête au point d'entrée
delta = d.base - p.binary.base                  # là où le système l'a chargé
d.add_breakpoint(0x140001000 + delta)
print(d.cont(), d.registers()["rcx"])
d.step_over()
d.kill()
```

## Fonctionnement

- `sextant/loader.py` projette le fichier en segments et relève points d'entrée, symboles, imports et exports.
- `sextant/disasm.py` décode les instructions avec SLEIGH et lit leur p-code pour les classer (sauts, appels,
  retours, formes conditionnelles) et trouver les adresses qu'elles référencent.
- `sextant/typesys.py` analyse les déclarations C et dispose les types selon le modèle de données du binaire.
- `sextant/signatures.py` produit et applique les signatures de fonctions.
- `sextant/analysis.py` trouve les fonctions, leurs blocs de base, les références croisées et les chaînes.
- `sextant/decompiler.py` pilote `sextant-decomp` (`native/decomp_server.cpp`) : l'image, les substituts d'imports,
  les noms, les zones en lecture seule et le contexte du processeur passent par un tube et le décompilateur répond
  en C.
- `sextant/program.py` assemble le tout avec la base du projet (`sextant/db.py`) ; l'analyse est refaite à chaque
  ouverture (quelques secondes) et seules vos modifications sont stockées.
- `sextant/debugger.py` est le débogueur, sur l'API de débogage Win32.
- `sextant/gui/` est la fenêtre ; `sextant/gui/layout.py` dispose les graphes.

## Tests

```
.venv\Scripts\pip install pytest
.venv\Scripts\python -m pytest
```

`tests/samples` contient le même petit programme compilé pour treize cibles (x86, x86-64, ARM, Thumb, AArch64, MIPS
gros et petit boutiste, PowerPC, PowerPC64, RISC-V 32/64, Mach-O x86-64 et ARM64) par `tests/samples/build.sh`. Les
tests vérifient sur chacune les fonctions trouvées, les chaînes, le listing et le C décompilé, puis le fichier
projet, les images brutes, la ligne de commande et la disposition des graphes. Un second programme avec une liste
chaînée (x86-64 et ARM) vérifie les types : dispositions selon chaque modèle de données, listing des données typées
et C décompilé avec les champs de structure. Une petite bibliothèque liée dans deux programmes (l'un avec symboles,
l'autre sans ; x86-64, i386, AArch64) vérifie les signatures, et un programme Windows sans bibliothèque C (x64 et
32 bits) le débogueur.

## Licences

Sextant est sous licence Apache 2.0. `third_party/ghidra` contient des parties de
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) (le décompilateur et les spécifications de processeurs),
sous licence Apache 2.0 (voir `third_party/ghidra/LICENSE` et `NOTICE`). pypcode est sous licences BSD 2 clauses,
Apache 2.0 et zlib, LIEF sous Apache 2.0 et PySide6 sous LGPL v3.
