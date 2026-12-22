# Praesidium

Seguridad para software hecho con IA. Funciona con cualquier lenguaje y con las IA que leen el formato `SKILL.md`, como Claude Code y Antigravity.

**La idea:** los escáneres corren en tu computadora y la IA solo recibe un resumen corto. El detalle se pide hallazgo por hallazgo.

**Es totalmente gratis.** Si te sirve, puedes [invitarme un café](https://app.recurrente.com/s/srnovus/pagar).

## Por qué nace

Hoy cualquiera puede crear un programa con ayuda de una IA. El problema es que la IA suele entregar algo que *funciona*, y que funcione no significa que sea seguro: llaves escritas en el código, bases de datos abiertas, usuarios que pueden ver datos de otros o paquetes que ni siquiera existen.

Las herramientas para encontrar esas fallas ya existen, pero son muchas, cada una responde a su manera, y darle todos esos reportes a una IA gasta los tokens que necesitas para programar.

Praesidium nace para juntarlas en un solo lugar: que sirva con cualquier lenguaje y cualquier IA, que hable en español claro y que gaste lo menos posible.

## Qué significa

*Praesidium* es una palabra en latín. En español significa **protección, defensa o guarnición**: el grupo que se queda cuidando un lugar. Eso hace con tu código. Se pronuncia "presidium".

## Instalar

Necesitas Python 3.9 o más nuevo.

**Con GitHub CLI**

```bash
gh extension install srnovus/gh-praesidium
gh praesidium escanear
```

**Como comando normal**

```bash
pipx install git+https://github.com/srnovus/gh-praesidium
praesidium escanear
```

**Para que lo use tu IA** (Claude Code, Antigravity)

```bash
gh praesidium instalar            # en este proyecto
gh praesidium instalar --global   # en todos
```

Abre una conversación nueva y pide: *revisa la seguridad de este proyecto*.

## Cómo se ve

```text
PRAESIDIUM solo cambios, 4 archivos | 1 critica 3 alta 0 media 0 baja
P3f1a9c2 CRITICA src/pagos.js:14 Llave real de Stripe en el código
P77b0e41 ALTA src/buscar.js:31 Consulta SQL armada con datos sueltos (+2 iguales)
SIN REVISAR: dependencias con fallas: necesita internet (--red); ...
Detalle: gh praesidium ver ID
```

*Ejemplo ilustrativo.* La última parte es importante: siempre dice qué **no** se revisó.

## Qué hace

- **Diseñar:** riesgos y decisiones antes de programar.
- **Construir:** 10 reglas mientras la IA escribe, y revisión de lo que cambió.
- **Auditar:** escaneo completo y revisión guiada de permisos, login y lógica.
- **Emergencia:** pasos si se filtró una llave o entraron al sistema.

## Qué revisa

Funciona solo, con 48 reglas propias por texto y 5 de flujo de datos. Si tienes instaladas estas 21 herramientas, las usa y une sus resultados sin repetirlos:

| Área | Herramientas |
|---|---|
| Llaves y contraseñas | Gitleaks, Betterleaks, detect-secrets |
| Código en varios lenguajes | Opengrep o Semgrep |
| Python | Bandit, Ruff |
| Node.js | njsscan |
| Android y iOS | mobsfscan |
| C y C++ | Flawfinder |
| Bash | ShellCheck |
| Docker | Hadolint, Checkov, Trivy |
| Terraform y Kubernetes | Checkov, Trivy |
| GitHub Actions | zizmor, actionlint |
| Dependencias | OSV-Scanner, pip-audit, npm audit, lockfile-lint, Trivy |
| Skills y modelos de IA | SkillSpector, picklescan |

¿Usas otra? Con `--sarif reporte.sarif` acepta cualquier herramienta que exporte ese formato, como CodeQL, gosec, Brakeman o Psalm.

## Comandos

```bash
gh praesidium preparar                # instala lo que necesita tu proyecto
gh praesidium validar                 # último paso: corre todo y dice si pasa
gh praesidium actions                 # lo mismo, en GitHub Actions
gh praesidium                         # igual que escanear
gh praesidium automatico              # se ejecuta solo en cada commit
gh praesidium escanear                # lo que cambió
gh praesidium escanear --base main    # tu rama contra main
gh praesidium escanear --todo         # todo el proyecto
gh praesidium escanear --todo --red   # con consultas a internet
gh praesidium ver ID                  # detalle de un hallazgo
gh praesidium verificar ID            # confirma el arreglo
gh praesidium escanear --sarif x.sarif  # suma otra herramienta
gh praesidium herramientas            # escáneres instalados
```

No gasta tokens si lo corres tú. Con `--fallar alta` termina con error si hay algo alto o crítico.

## Validar antes de publicar, sin IA

```bash
gh praesidium preparar   # una sola vez
gh praesidium validar    # antes de cada publicación
```

`preparar` mira tu proyecto, te enseña qué herramientas le faltan y las instala si aceptas. `validar` corre todo ya configurado y termina con un resultado:

| Resultado | Qué significa | Código |
|---|---|---|
| **PASA** | Las herramientas no encontraron nada crítico ni alto | 0 |
| **NO PASA** | Hay algo crítico o alto por corregir | 1 |
| **INCOMPLETO** | No apareció nada grave, pero faltó revisar algo | 2 |

No usa IA ni tokens. Sí usa internet para revisar dependencias; `--sin-red` lo evita, pero el resultado puede quedar incompleto. Pasar no garantiza que el software sea seguro: ninguna herramienta revisa permisos, login ni la lógica de tu negocio.

## En GitHub Actions

```bash
gh praesidium actions
```

Crea `.github/workflows/praesidium.yml`. Al subirlo, GitHub instala las herramientas y valida cada push y pull request en sus servidores, sin IA. Si algo no pasa, marca la línea exacta.

Para que sea **el último paso antes de publicar**, haz que tu trabajo de despliegue dependa de él, dentro del mismo workflow:

```yaml
  publicar:
    needs: validar
```

- Todo queda fijado a un commit exacto y solo con permiso de lectura.
- Si algo quedó sin revisar, avisa pero no falla. Para que falle: `gh praesidium actions --estricto`.
- En un repositorio público, los resultados también son públicos.

## Que se ejecute solo en tu computadora

```bash
gh praesidium automatico
```

Actívalo una vez en cada proyecto. Desde ahí, Git corre una revisión rápida antes de cada `commit`, sin importar si lo haces tú o tu IA, y sin gastar tokens.

- Si hay algo **crítico**, como una llave en el código, detiene el commit.
- Si es menos grave, avisa y lo deja pasar.
- Usa solo las reglas propias, para no hacerte esperar. Corre `gh praesidium escanear --todo` antes de publicar.
- Si ya tienes un hook o usas Husky, no lo toca: te dice qué línea agregar.
- Para una emergencia, `git commit --no-verify` lo salta. Para quitarlo, `gh praesidium automatico --quitar`.

## Privacidad

`escanear` y `automatico` no consultan nada en línea, salvo que agregues `--red`. `validar` sí usa internet, y `--sin-red` lo apaga. En ambos casos se envían nombres y versiones de dependencias, no tu código. `preparar` descarga las herramientas que aceptes. Los secretos salen tapados. Los resultados quedan en `.praesidium/`, que Git ignora.

## Límites

- Es la versión 0.5. Reduce riesgos, pero no reemplaza una auditoría ni garantiza que un software sea seguro.
- JavaScript, Python y PHP tienen más cobertura. En los demás hay reglas básicas y guía.
- Las reglas por texto pueden dar falsas alarmas o no ver fallas repartidas en varios archivos.
- En `.praesidium/ignorar.json` y en la configuración de otros escáneres se pueden ocultar hallazgos. El resumen lo avisa.
- Todavía no prueba la app en funcionamiento (ZAP, Nmap).
- La conexión con Gitleaks, OSV-Scanner y Trivy se probó con respuestas simuladas. Opengrep se probó con Semgrep. Las demás, con los programas reales en Linux.
- Algunos revisores de skills, como SkillSpector, marcan Praesidium como riesgoso porque ejecuta otros programas y contiene los patrones de ataque que busca. No nos creas a ciegas: el código es corto y puedes leerlo.

## Pruebas

```bash
python3 tests/probar.py                 # sin internet
PRUEBAS_RED=1 python3 tests/probar.py   # incluye las que usan internet
```

Las pruebas de una herramienta que no tienes instalada se saltan.

## Gratis hoy, y mañana

Praesidium es totalmente gratis. Más adelante habrá una versión comercial con servicios adicionales para sostener el proyecto. Lo que ya se publicó con licencia AGPL seguirá disponible con esa licencia.

## Apoyar el proyecto

Si te ayudó a encontrar una falla, puedes [invitarme un café](https://app.recurrente.com/s/srnovus/pagar), dejar una estrella o reportar una falsa alarma.

## Licencia

Copyright (C) 2026 Bryan Javier Ramos Caceres

Praesidium es software libre bajo la [GNU AGPL v3](LICENSE) o cualquier versión posterior (`AGPL-3.0-or-later`). Puedes usarlo, estudiarlo, cambiarlo y compartirlo. Si distribuyes una versión modificada, o la ofreces como servicio por internet, debes dar su código con esta misma licencia. Se entrega sin garantía.

Analizar tu proyecto con Praesidium no cambia la licencia de tu código.
