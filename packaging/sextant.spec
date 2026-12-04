# PyInstaller: sextant.exe (console) and sextant-gui.exe (window) in one folder, with the decompiler
# (bin/sextant-decomp.exe), the processor specifications (specs/) and Sextant's data.
#   pyinstaller packaging/sextant.spec --distpath dist/pyinstaller --workpath build/pyinstaller
import os

from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
BUILD = os.path.join(ROOT, "build")

datas = [(os.path.join(ROOT, "sextant", "data"), os.path.join("sextant", "data"))]
datas += collect_data_files("pypcode")
binaries = collect_dynamic_libs("pypcode") + collect_dynamic_libs("lief")
binaries += [(os.path.join(BUILD, "sextant-decomp.exe"), "bin")]
datas += [(os.path.join(BUILD, "specs"), "specs")]
hidden = collect_submodules("sextant") + ["pypcode", "lief"]
excludes = ["tkinter", "clang", "PyInstaller", "pytest", "IPython", "numpy",
            "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQml", "PySide6.QtQuick",
            "PySide6.Qt3DCore", "PySide6.QtMultimedia", "PySide6.QtPdf", "PySide6.QtCharts",
            "PySide6.QtDataVisualization", "PySide6.QtNetwork", "PySide6.QtOpenGL", "PySide6.QtSql",
            "PySide6.QtSvg", "PySide6.QtTest", "PySide6.QtXml", "PySide6.QtDesigner", "PySide6.QtHelp"]
icon = os.path.join(ROOT, "sextant", "data", "sextant.ico")


def analysis(script):
    return Analysis([os.path.join(SPECPATH, script)], pathex=[ROOT], binaries=binaries, datas=datas,
                    hiddenimports=hidden, excludes=excludes, noarchive=False)


cli = analysis("sextant_cli.py")
gui = analysis("sextant_gui.py")
cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True, name="sextant", console=True, icon=icon,
              version=os.path.join(SPECPATH, "version.txt"))
gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True, name="sextant-gui", console=False,
              icon=icon, version=os.path.join(SPECPATH, "version.txt"))
COLLECT(cli_exe, gui_exe, cli.binaries, cli.datas, gui.binaries, gui.datas, name="Sextant")
