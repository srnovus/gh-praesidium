#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Bryan Javier Ramos Caceres
"""Copia Praesidium a las carpetas que leen Claude Code, Antigravity y otras IA.

  python3 instalar.py RUTA_DEL_PROYECTO     instala en ese proyecto
  python3 instalar.py --global              instala para todos tus proyectos
"""
import shutil, sys
from pathlib import Path

ORIGEN = Path(__file__).resolve().parent
QUE = ["SKILL.md", "LICENSE", "scripts", "references", "assets"]


def main(args=None):
    args = sys.argv[1:] if args is None else args
    if len(args) != 1 or args[0] in ("-h", "--help"):
        print(__doc__)
        return 2
    if args[0] == "--global":
        casa = Path.home()
        destinos = [casa / ".claude/skills", casa / ".gemini/config/skills"]
    else:
        raiz = Path(args[0]).resolve()
        if not raiz.is_dir():
            print("No existe esa carpeta")
            return 1
        destinos = [raiz / ".claude/skills", raiz / ".agents/skills"]
    for d in destinos:
        final = d / "praesidium"
        if final.is_symlink() or final.resolve() == ORIGEN:
            print("Omitido:", final)
            continue
        if final.exists():
            if not (final / "scripts/praesidium.py").is_file():
                print("Ya existe algo distinto ahí, no lo toco:", final)
                continue
            shutil.rmtree(final)
        final.mkdir(parents=True)
        for n in QUE:
            o = ORIGEN / n
            if o.is_dir():
                shutil.copytree(o, final / n, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy2(o, final / n)
        print("Instalado:", final)
    print("Abre una conversación nueva y pide: revisa la seguridad de este proyecto")
    return 0


if __name__ == "__main__":
    sys.exit(main())
