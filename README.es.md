# n8n-sentinel

**Sigue lo que llega de afuera a través de tus flujos de n8n** y te dice dónde puede terminar el texto de un desconocido: en un comando del servidor, en una consulta SQL, en el dominio de una petición HTTP o en un agente de IA que puede enviar, escribir o borrar cosas.

Sin dependencias. Corre sin internet sobre los JSON exportados, en CI (SARIF para el escaneo de código de GitHub) o contra una instancia en vivo.

[Read in English](README.md)

```bash
npx n8n-sentinel flujos/ --lang es
```

```
Support bot (deliberately vulnerable demo)  [activo]  examples/vulnerable-bot.json
  CRÍTICO  command-injection  "Render invoice"  :109
           Texto de afuera llega a un comando del servidor. El comando se arma con datos que vienen de «Order webhook».
           Camino: Order webhook → Normalize → Render invoice
           Arreglo: Nunca armes comandos con lo que llega. Usa un comando fijo y pasa solo valores que estén en una lista permitida.

  ALTO     ai-agent-untrusted-tools  "AI Agent"  :27
           Un agente de IA que manejan desconocidos puede hacer acciones. Recibe lo que llega por
           «When chat message received» y puede usar: "Send email" (gmailTool: send), "Look up order" (postgresTool: executeQuery).
           Camino: When chat message received → AI Agent
           Arreglo: Que lo sensible lo decida el código: parámetros fijos en vez de $fromAI, un IF o una aprobación
           humana antes de enviar, cobrar o borrar, y solo las herramientas que esta conversación necesita.
```

## ¿Por qué otro revisor?

Los revisores que miran un nodo a la vez te pueden decir que un webhook no tiene autenticación o que un nodo Code usa `eval`. Lo que no te dicen es si el texto de ese webhook **público** de verdad **llega** a ese `eval`, o si el mensaje de WhatsApp de un cliente termina dentro de una consulta SQL cuatro nodos después.

n8n-sentinel arma el mapa del flujo y lo recorre desde cada entrada que recibe contenido de afuera. Por eso cada hallazgo trae el **camino** que lo hace explotable, y los nodos que solo corren con un horario no se reportan.

Además conoce algunas cosas que quitan ruido en flujos reales:

- Un webhook sin autenticación que **verifica la firma del proveedor** en los nodos siguientes (`x-hub-signature-256` de Meta, `Stripe-Signature`, un HMAC, un token de cabecera comparado en un IF) no se reporta como abierto.
- Un **nodo Config** (un Set con valores fijos, o un Code que devuelve `cfg: CFG` desde un `const CFG = {...}`) no contamina los campos que guarda como constantes.
- Las **llaves públicas** (`sb_publishable_` y JWT anon de Supabase, `pk_` de Stripe) no se reportan como filtradas.
- El rastreo sigue las llamadas **Execute Workflow** hacia los subflujos que revises juntos.
- Los parámetros de herramientas llenados con **`$fromAI()`** cuentan como controlados por el atacante cuando lo que recibe el agente lo está.

## Qué reporta

| regla | gravedad | qué detecta |
|---|---|---|
| `command-injection` | crítica | texto de afuera dentro de un comando de Execute Command o SSH |
| `hardcoded-secret` | crítica | llaves de API, tokens y llaves privadas con forma conocida (OpenAI, Anthropic, OpenRouter, Stripe live, GitHub, Slack, AWS, Google, Meta, secret y service_role de Supabase, Telegram...) en parámetros, `staticData` o datos fijados |
| `sql-injection` | alta | `{{ }}` con datos de afuera dentro de una consulta SQL escrita a mano (Postgres, MySQL, MSSQL, Oracle, Snowflake...) |
| `ssrf` | alta / media | el que llama decide el **dominio** de un HTTP Request (alta cuando cualquiera puede llamar a la entrada) |
| `code-eval` | alta | `eval`, `new Function`, `child_process`, `exec` en un Code al que se llega desde afuera |
| `ai-agent-untrusted-tools` | alta | un agente de IA que alimentan desconocidos y que tiene herramientas para enviar, escribir, borrar, correr código o llamar flujos |
| `unauthenticated-entry` | alta / baja | un webhook o MCP Server Trigger sin autenticación ni comprobación de quién llama (baja cuando solo lo protege una URL larga al azar, que nunca se imprime) |
| `secret-in-parameter` | alta | un valor escrito a mano en un campo llamado `Authorization`, `apikey`, `token`, `password`... |
| `ai-agent-untrusted-data` | media | el mismo agente, con herramientas que solo leen (igual le pueden pedir que revele lo que devuelven) |
| `tls-verification-off` | media | "Ignore SSL Issues" encendido |
| `pinned-data` | baja | datos fijados que viajan con cada exportación |

`npx n8n-sentinel --rules --lang es` muestra la lista. Las llaves nunca se imprimen completas: solo su tipo y sus primeros 4 caracteres.

### Qué cuenta como contenido de afuera

Los webhooks, los Form y Chat triggers públicos, los MCP Server Triggers, el correo (IMAP) y todos los triggers de aplicaciones (WhatsApp, Telegram, Slack, Gmail, GitHub...) empiezan un camino. Los de horario, manual, error, n8n y subflujo no, salvo que un flujo revisado llame a ese subflujo desde un camino contaminado.

## Uso

```
n8n-sentinel <archivo.json|carpeta> [...]  flujos exportados (uno, una lista o una página de la API)
n8n-sentinel -                             lee una exportación desde la entrada estándar
n8n-sentinel --url https://n8n.ejemplo     lee todos los flujos de una instancia en vivo

  --format text|json|sarif   formato de salida (por defecto: text)
  --lang en|es               idioma del reporte de texto (por defecto: el de tu sistema)
  --fail-on <gravedad>       sale con 1 desde esta gravedad: critical | high | medium | low | none (por defecto: high)
  --min-severity <gravedad>  oculta lo que esté por debajo (por defecto: low)
  --ignore <ids>             reglas a saltar, separadas por comas
  --verbose                  explica por qué importa cada hallazgo
  --rules                    lista las reglas y sale
```

Códigos de salida: `0` limpio, `1` hallazgos desde `--fail-on`, `2` error de uso o de entrada.

El JSON sale del editor (`⋯` → Download), de `n8n export:workflow --all --output=flujos.json`, o la herramienta lo lee de la API.

### Instancia en vivo

```bash
N8N_API_KEY=... npx n8n-sentinel --url https://n8n.ejemplo.com --lang es
```

La llave solo se lee de la variable de entorno (nunca de los argumentos, que quedan en el historial de la consola), solo viaja por HTTPS (HTTP plano solo para `localhost`) y no se siguen redirecciones, para que no se pueda reenviar a otro servidor. Basta una llave de solo lectura.

### Silenciar un hallazgo

Escribe en las **Notas** del nodo, con tu razón:

- `sentinel-ignore: command-injection` salta esa regla en ese nodo (`sentinel-ignore` solo, salta todas).
- `sentinel-trusted` marca un nodo cuya salida son solo constantes, para que lo que se lea de él no cuente como dato de afuera.

## En CI con el escaneo de código de GitHub

Mira el ejemplo de `.github/workflows/n8n-sentinel.yml` en el [README en inglés](README.md#in-ci-with-github-code-scanning): sube el SARIF y los hallazgos aparecen en la pestaña Security y como anotaciones en el pull request, en la línea del nodo.

## Límites, sin rodeos

- El análisis sigue **nodos**, no campos sueltos. Si a un nodo le llega algo de afuera, todo lo que saca cuenta como de afuera, salvo los campos constantes descritos arriba. Cuando un hallazgo es falsa alarma, el camino te dice por qué salió; usa `sentinel-trusted` o `sentinel-ignore` con tu razón.
- La respuesta de una petición HTTP o una fila de la base se trata igual que lo que entró. Los casos de segundo orden (lo que un cliente guardó ayer) solo salen cuando comparten camino con una entrada.
- La detección de verificaciones es aproximada. Una comprobación que no reconozca se documenta con `sentinel-ignore: unauthenticated-entry`.
- Lee flujos; no revisa la configuración de tu instancia, tus credenciales ni los nodos de la comunidad. El comando `n8n audit` de n8n cubre parte de eso.

## Desarrollo

```bash
npm test
```

Sin dependencias. Las pruebas fabrican sus llaves falsas en el momento, así que en este repositorio no vive ningún texto con forma de llave y los detectores de secretos no se disparan.

Los issues y pull requests son bienvenidos, sobre todo flujos reales (sin llaves) donde la herramienta se equivoque.

## Licencia

MIT
