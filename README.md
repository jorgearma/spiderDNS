# dns-recon

Herramienta modular de reconocimiento DNS y descubrimiento de subdominios para dominios e IPs.

`dns-recon` combina fuentes **pasivas**, módulos **activos** y módulos de **search intelligence** para generar un inventario unificado de hosts, IPs, tipos de registro y metadatos útiles para security assessments y surface mapping.

## Tabla de contenidos

1. [Características](#características)
2. [Arquitectura](#arquitectura)
3. [Requisitos](#requisitos)
4. [Instalación rápida](#instalación-rápida)
5. [Configuración](#configuración)
6. [Uso de CLI](#uso-de-cli)
7. [Catálogo de módulos](#catálogo-de-módulos)
8. [Flujo de ejecución](#flujo-de-ejecución)
9. [Formato de salida](#formato-de-salida)
10. [Rendimiento y tuning](#rendimiento-y-tuning)
11. [Extender con nuevos módulos](#extender-con-nuevos-módulos)
12. [Limitaciones conocidas](#limitaciones-conocidas)
13. [Seguridad y uso responsable](#seguridad-y-uso-responsable)

## Características

- Ejecución asíncrona y concurrente de módulos.
- Soporte para targets tipo **dominio** e **IP** (según capacidades de cada módulo).
- Detección de wildcard DNS en bruteforce para reducir falsos positivos.
- Enriquecimiento opcional con verificación de disponibilidad (`--verify`).
- Detección de CDN/proxy por:
  - rangos IP conocidos,
  - cadena CNAME,
  - fingerprints HTTP headers,
  - lookup ASN.
- Detección de posibles candidatos a fuga de IP de origen (origin leak candidates).
- Filtro estricto por apex domain (`--strict`).
- Exportación a JSON y CSV.
- Interfaz de consola con progreso por módulo y resumen final.

## Arquitectura

```text
dns-recon/
├── main.py                  # CLI, orquestación y pipeline
├── core/
│   ├── base_module.py       # contrato BaseModule
│   ├── result.py            # modelo ReconResult
│   ├── target.py            # parsing de target (dominio/IP)
│   └── engine.py            # utilidades de merge y filtrado
├── config/
│   └── settings.py          # carga de variables de entorno
├── modules/
│   ├── passive/             # fuentes OSINT pasivas
│   ├── active/              # DNS/HTTP activos
│   └── search/              # buscadores y code search
└── output/
    ├── console.py           # renderizado Rich en terminal
    └── exporter.py          # exportación JSON/CSV
```

### Modelo de datos

Todos los módulos devuelven una lista de `ReconResult` con:

- `host`
- `source`
- `ips`
- `record_type`
- `metadata`
- `found_at`

Luego se hace deduplicación por host (`case-insensitive`) y merge de:

- fuentes (`sources`)
- IPs (`ips`)
- tipos de registro (`record_types`)
- metadatos (`metadata`)

## Requisitos

- Python `>= 3.10` (se usan type hints con operador `|`).
- Acceso a red saliente para consultas DNS/HTTP.
- API keys opcionales para módulos premium o con cuota.

Dependencias principales:

- `httpx`
- `aiohttp`
- `dnspython`
- `click`
- `rich`
- `python-dotenv`

## Instalación rápida

```bash
git clone <tu-repo>
cd dns-recon

python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

Después, edita `.env` según los módulos que quieras usar.

## Configuración

Variables disponibles en `.env`:

| Variable | Requerida | Módulo(s) | Descripción |
|---|---|---|---|
| `VIRUSTOTAL_API_KEY` | Opcional | VirusTotal | API key para subdomains/resolutions |
| `CENSYS_API_ID` | Opcional | Censys | Credencial Censys |
| `CENSYS_API_SECRET` | Opcional | Censys | Credencial Censys |
| `ALIENVAULT_API_KEY` | Opcional | AlienVault OTX | Mejora acceso/rate limit |
| `URLSCAN_API_KEY` | Opcional | URLScan.io | API key URLScan |
| `GOOGLE_API_KEY` | Opcional | Google Dorks | API key de Google Custom Search |
| `GOOGLE_CX` | Opcional | Google Dorks | Search Engine ID (CX) |
| `BING_API_KEY` | Opcional | Bing Dorks | API key Bing Search |
| `GITHUB_TOKEN` | Opcional | GitHub Search | Token para elevar cuota de requests |
| `WORDLIST_PATH` | Recomendado | DNS Bruteforce | Ruta a wordlist |
| `BRUTEFORCE_CONCURRENCY` | Recomendado | DNS Bruteforce | Concurrencia de consultas DNS |
| `DNS_TIMEOUT` | Recomendado | Active modules | Timeout DNS por consulta |
| `DNS_RESOLVERS` | Recomendado | Active modules | Resolvers separados por coma |

Ejemplo:

```env
WORDLIST_PATH=wordlists/subdomains.txt
BRUTEFORCE_CONCURRENCY=50
DNS_TIMEOUT=3.0
DNS_RESOLVERS=8.8.8.8,1.1.1.1,9.9.9.9
```

## Uso de CLI

```bash
python main.py [OPCIONES] TARGET
```

### Opciones

- `--only, -o MODULE` Ejecuta solo módulos concretos (repetible).
- `--skip, -s MODULE` Excluye módulos concretos (repetible).
- `--no-active` Desactiva módulos activos.
- `--no-search` Desactiva módulos de buscadores/code search.
- `--strict` Mantiene solo hosts dentro del apex del target.
- `--verify` Verifica DNS + probe HTTP/HTTPS de cada host resultado.
- `--json` Exporta JSON.
- `--csv` Exporta CSV.
- `--out-dir` Directorio de exportación (default: `output`).
- `--list-modules` Lista módulos disponibles y termina.

### Ejemplos

```bash
# Recon básico sobre dominio
python main.py example.com

# Recon básico sobre IP
python main.py 1.1.1.1

# Solo pasivo y exportación JSON
python main.py example.com --no-active --json

# Ejecutar módulos concretos
python main.py example.com --only "VirusTotal" --only "crt.sh"

# Recon completo + verify + strict + export doble
python main.py example.com --verify --strict --json --csv

# Ver catálogo de módulos
python main.py --list-modules
```

## Catálogo de módulos

### Passive

- `VirusTotal` (dominio + IP)
- `crt.sh` (dominio)
- `Censys` (dominio + IP)
- `AlienVault OTX` (dominio + IP)
- `URLScan.io` (dominio + IP)
- `HackerTarget` (dominio)
- `Wayback Machine` (dominio)

### Active

- `DNS Bruteforce` (dominio)
- `CDN Detect` (dominio + IP)
- `DNS Records` (dominio)
- `Verify` (se ejecuta como fase opcional cuando se usa `--verify`)

### Search

- `Google Dorks` (dominio)
- `Bing Dorks` (dominio)
- `GitHub Search` (dominio)

## Flujo de ejecución

1. Parseo y normalización del `TARGET` (`core.target.Target`).
2. Selección de módulos por flags CLI (`--only`, `--skip`, `--no-active`, `--no-search`).
3. Filtrado por compatibilidad (`supports_domains`, `supports_ips`).
4. Ejecución concurrente de módulos con barra de progreso.
5. Recolección de errores por módulo sin abortar el pipeline completo.
6. Deduplicación y merge de resultados.
7. Aplicación opcional de filtro `--strict`.
8. Verificación opcional (`--verify`) y enriquecimiento de metadatos.
9. Render en consola (tabla, bloque CDN/proxy, origin leak candidates).
10. Export opcional a JSON/CSV.

## Formato de salida

### Consola

- Tabla principal con `HOST`, `IP` y `STATUS` (si `--verify`).
- Sección `CDN / Proxy` con proveedores, métodos de detección, cadena CNAME, headers y ASN.
- Sección `Origin IP Leak Candidates` cuando hay indicios.
- Resumen final: total de hosts, tiempo, cantidad de errores por módulos.

### JSON

Archivo: `output/<target>_<timestamp>.json`

Estructura:

```json
{
  "target": "example.com",
  "generated": "2026-04-19T20:00:00.000000",
  "hosts": [
    {
      "host": "api.example.com",
      "sources": ["crt.sh", "DNS Bruteforce"],
      "ips": ["203.0.113.10"],
      "record_types": ["A", "CT"],
      "metadata": {}
    }
  ]
}
```

### CSV

Archivo: `output/<target>_<timestamp>.csv`

Columnas:

- `host`
- `sources` (separado por `|`)
- `ips` (separado por `|`)
- `record_types` (separado por `|`)

## Rendimiento y tuning

- Ajusta `BRUTEFORCE_CONCURRENCY` según capacidad de red y del resolver.
- Ajusta `DNS_TIMEOUT` para redes lentas/inestables.
- Configura `DNS_RESOLVERS` propios para mayor estabilidad.
- Ten en cuenta límites de rate en APIs externas (VirusTotal, GitHub, etc.).

## Extender con nuevos módulos

1. Crea un archivo en la categoría adecuada (`modules/passive|active|search/`).
2. Hereda de `BaseModule`.
3. Define:
   - `name`
   - `description`
   - `category`
   - `supports_domains` / `supports_ips`
4. Implementa `async def run(self, target: Target) -> list[ReconResult]`.
5. Registra la instancia en `ALL_MODULES` en `main.py`.

Plantilla mínima:

```python
from core.base_module import BaseModule
from core.target import Target
from core.result import ReconResult


class MyModule(BaseModule):
    name = "My Module"
    description = "Describe what this module does"
    category = "passive"
    supports_domains = True
    supports_ips = False

    async def run(self, target: Target) -> list[ReconResult]:
        return [ReconResult(host=target.value, source=self.name)]
```

## Limitaciones conocidas

- El cálculo de apex domain es simple (últimos dos labels); en TLDs multinivel (`co.uk`, etc.) puede no ser perfecto.
- Algunos filtros de host usan matching por inclusión de string, lo que puede introducir ruido en ciertos casos.
- `wordlists/*.txt` está ignorado por git: la wordlist debe gestionarse localmente.
- `Verify` y `CDN Detect` hacen probes HTTP con validación TLS deshabilitada para maximizar compatibilidad de fingerprinting.

## Seguridad y uso responsable

- Usa esta herramienta solo sobre activos con autorización explícita.
- Los módulos activos generan tráfico real (consultas DNS y peticiones HTTP).
- Respeta términos de servicio y límites de APIs de terceros.
- Evita escanear objetivos fuera de alcance legal o contractual.

