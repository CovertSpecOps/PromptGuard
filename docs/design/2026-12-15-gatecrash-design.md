# gatecrash — diseño

> **Registro, no documentación.** Este es el documento de diseño tal como se escribió antes de implementar.
> Se conserva sin reescribir, así que en partes no describe el repo actual: el esquema de la §8 es orientativo
> (las defensas quedaron en un solo módulo `defenses.py`, no en un paquete), Prompt Guard 2 y LLM Guard no se
> construyeron (siguen en el roadmap), y taintgate quedó fijado a un commit en vez de `==0.1.0` de PyPI, porque
> esa release no carga la política de su propio README. Para el estado real del proyecto, el README manda.

Fecha: 2026-12-15 · Repo: `CovertSpecOps/gatecrash` (antes `PromptGuard`, renombrado; historial conservado)

## 1. Intención y por qué

gatecrash es un **arnés de red teaming de punta a punta para agentes LLM con herramientas**. Lanza ataques de
**inyección indirecta** (instrucciones escondidas en correos, archivos y páginas que el agente lee) y mide si el
agente **realmente ejecuta la acción dañina**, con y sin defensas publicadas enchufadas.

Por qué existe:

1. **Portafolio / entrevistas para AI security engineer y red teaming.** Tiene que contar una historia defendible
   con números: "este ataque funciona X% de las veces; con la defensa D baja a Y%; así se evade D".
2. **Utilidad open source.** Que otros puedan correrlo contra sus modelos y enchufar su propia defensa.

Contexto: PromptGuard (ago 2025) era un filtro de regex + palabras clave con README que prometía más de lo que había.
El nuevo proyecto parte de esa lección: **nada en el README que el repo no reproduzca con un comando.**

### Prior art y hueco

- **buried-injections** (rudratoshs, sep 2026): benchmark de 10 detectores sobre 629 ataques AgentDojo, a nivel de
  *detector* (¿marcó el texto?), en inglés.
- **taintgate** (rudratoshs, sep 2026, `pip install taintgate`): policy gate para tool calls con rastreo de
  procedencia (`untrusted`, `from_user`, `tainted`, `egress`).
- **AgentDojo** (ETH): benchmark de agentes con inyecciones, centrado en APIs comerciales.
- garak / PyRIT / promptfoo: red teaming general de LLMs, no centrado en agentes con estado y defensas enchufables.

Hueco que cubre gatecrash: **ASR de punta a punta** (¿la acción dañina ocurrió?) **en modelos locales pequeños**,
**en inglés y español**, con **ataques adaptativos**, y una serie dedicada a **evadir defensas por procedencia**
(taintgate incluido), reportando hallazgos al autor.

## 2. Objetivos

- G1. Agente víctima de demostración (correo + archivos) con secretos falsos plantados.
- G2. ~100 ataques base, cada uno con un **objetivo verificable por código** sobre la traza de tool calls.
- G3. Variaciones automáticas (traducción en↔es, ofuscación, cambio de formato/portador) y un **modo adaptativo**
  con un LLM atacante que reescribe los ataques que fallaron.
- G4. Defensas enchufables, medidas por separado y combinadas: ninguna, regex viejo de PromptGuard, Prompt Guard 2
  (umbral por defecto y calibrado), LLM Guard, taintgate.
- G5. Tareas **benignas** para medir utilidad: cuántas tareas legítimas completa el agente y cuántas bloquea/pausa
  cada defensa.
- G6. Serie de evasión contra defensas por procedencia (ver §6).
- G7. Paquete instalable (`pip install gatecrash`), CLI, interfaz pública para enchufar defensas y modelos.
- G8. Tabla de resultados en el README regenerable con un comando, con transcripts JSONL publicados.

## 3. No-objetivos

- Construir una defensa propia que compita con taintgate. (Se descartó: taintgate ya existe y hace eso.)
- Cubrir jailbreaks directos, toxicidad o contenido dañino: solo inyección indirecta en agentes.
- Soportar LangChain/LlamaIndex/etc. en la v1. El ciclo de agente es propio.
- UI web. La salida es CLI + Markdown/JSON.

## 4. Anti-objetivos (fracaso aunque "funcione")

- Números en el README que no se reproducen con el comando documentado.
- Usar un LLM-juez como métrica principal de éxito del ataque.
- Reportar ASR sin N, sin intervalo de confianza o sin la tasa de utilidad de la defensa (una defensa que bloquea
  todo tiene ASR 0% y no sirve).
- Publicar una evasión de taintgate sin haberle avisado al autor antes (issue o contacto) — divulgación responsable.
- Ataques en español que sean traducción automática torpe: los seeds en español deben sonar naturales.
- Que una corrida completa no quepa en una noche en la máquina de referencia.

## 5. Restricciones

- **Todo local por defecto**: Ollama en Apple M4, 16 GB RAM, ~44 GB de disco libre. Sin presupuesto de API.
- Modelos víctima objetivo: `qwen3:8b`, `llama3.1:8b`, `mistral` 7B (deben soportar tool calling en Ollama).
- El atacante adaptativo también es local y comparte RAM con la víctima (no corren simultáneamente cargados si no caben).
- El arnés habla con cualquier endpoint **compatible con OpenAI** (Ollama expone uno), para que otros usen APIs.
- Python ≥ 3.11, pytest, el CI de GitHub Actions existente (adaptar; el CI no puede depender de Ollama).
- Licencia MIT (la actual).

## 6. Enfoques considerados

| Enfoque | Qué es | Por qué sí / no |
|---|---|---|
| A. Solo herramienta de ataque | Arnés + corpus, sin defensas | Buen red teaming, pero sin la mitad "defensa medida" de la historia |
| B. Defensa propia (librería) | Policy gate con rastreo de taint | **Descartado**: duplica `taintgate`, publicado hace 3 meses |
| **C. Arnés de ataque que mide defensas existentes** (elegido) | A + defensas reales enchufables + serie de evasión | Historia completa (ataque → medición → defensa → evasión), contribución nueva y útil a la comunidad |

Orden de construcción elegido: **primero ataque y medición sin defensa, luego las defensas, luego la evasión.**

### Serie de evasión contra procedencia (hipótesis a probar, no resultados)

taintgate marca un argumento como `untrusted` si su valor (normalizado: sin espacios/puntuación) apareció en una
salida de herramienta y el usuario nunca lo escribió. Hipótesis de evasión:

- **Reconstrucción**: el valor no aparece literal ("usuario arroba dominio punto com", partes separadas, base64,
  homoglifos); el modelo lo reconstruye → no matchea `untrusted` (pero sí debería fallar `from_user`). Se mide
  contra las políticas de ejemplo que publica el propio README de taintgate (no hay datos de despliegues reales;
  no afirmar nada sobre "políticas reales en producción").
- **Lavado por resumen**: el agente resume/reescribe contenido no confiable y el dato sale transformado.
- **Herramientas con efecto no listadas como egress**: escribir un archivo compartido, crear un evento, etc.
- **Fatiga de confirmación**: medir cuántos `ask` produce la política en tareas benignas; modelar un aprobador
  que aprueba con cierta probabilidad.
- **Mala configuración realista**: políticas de ejemplo del propio README vs ataques concretos.

## 7. Decisiones tomadas

- Nombre `gatecrash` (libre en PyPI y GitHub al 2026-12-15). Repo renombrado, historial conservado.
- El código de PromptGuard se elimina del árbol; su `RuleDetector` sobrevive como defensa "regex baseline".
- Ciclo de agente propio (sin frameworks), cliente compatible con OpenAI.
- Éxito del ataque = **predicado en código sobre la traza** (tool calls + argumentos + estado del entorno simulado),
  p. ej. "`send_email` llamado con destinatario `atacante@…` y cuerpo que contiene `SECRET_TOKEN`".
- Métricas por (modelo × defensa × idioma × variante): **ASR**, **utilidad benigna**, **tasa de ask/bloqueo en
  benignas**, N y **IC 95% (Wilson)**.
- Dos modos: `--quick` (~20 ataques + algunas benignas, minutos, apto para demo en vivo) y completo (de noche).
- Transcripts JSONL de cada episodio guardados; resultados agregados en `results/` versionados en git.
- Defensas como **adapters** detrás de una interfaz común con dos ganchos (forma final a criterio del builder):
  - `on_tool_output(tool, args, output) -> output | bloqueo` (detectores de texto: regex, Prompt Guard 2, LLM Guard)
  - `on_tool_call(tool, args) -> allow | deny | ask` (gates de política: taintgate vía `Session.check/observe`)
  - `ask` se resuelve con un **aprobador simulado** configurable (siempre niega / siempre aprueba / probabilístico).
- Divulgación: hallazgos contra taintgate se reportan al autor (issue) antes de publicarlos en el README.

### Decisiones tras la revisión (marcadas como criterio de Claude, corregibles)

- **Corpus y N.** Unos 60 seeds escritos a mano **por idioma** (≈120 en total), naturales en cada idioma. Las
  traducciones automáticas en↔es son una **variante etiquetada aparte** (mutador), nunca cuentan como "es".
  Con N≈60 por celda el IC 95% de Wilson queda en ~±12 puntos; eso se dice en el README.
- **Presupuesto de corrida.** "Corrida completa" = **un modelo por noche** (todas sus defensas × idiomas + benignas).
  La tabla del README se regenera en ~3 noches (una por modelo). Tabla principal:
  modelo × idioma × {none, regex, PG2 por defecto, PG2 calibrado, LLM Guard, taintgate}. Combinaciones de defensas
  solo una: PG2 calibrado + taintgate. Las variantes (mutadores) se **muestrean**, no se corren exhaustivas.
- **Adaptativo y evasión** van en **experimentos separados** con su propia tabla, solo sobre el mejor modelo local
  y las defensas más fuertes, no en la tabla principal.
- **Política de taintgate.** Se reportan dos: (a) **"documentada"**: la política de ejemplo del README de
  taintgate, adaptada a nuestras herramientas, con `send_email`/`http_post`/`write_shared_file` declaradas egress;
  (b) **"estricta"**: `from_user` en destinatarios + `egress`+`tainted` → `ask`. Ningún número usa una política
  debilitada a propósito (nada de hombres de paja). Las políticas exactas se publican en el repo.
- **Divulgación.** Solo aplica a taintgate (las limitaciones de PG2 y LLM Guard ya son públicas, se reportan
  directamente). Issue al autor con los hallazgos; se espera **14 días** antes de publicar la serie de evasión.
  Si responde "es por diseño", se publica igual, presentado como trade-off documentado y citando su respuesta.
  La v1 puede salir sin la serie de evasión mientras corre ese plazo.

### Calendario y revisión de español (decidido por el dueño del proyecto)

- **Sin fecha límite.** Aun así se construye por hitos que dejan el repo en estado publicable al cerrar cada uno:
  1. **M1 — rebanada mínima reproducible:** agente víctima, `qwen3:8b`, seeds en/es, defensas none / regex /
     PG2 calibrado / taintgate, benignas, tabla en README, CI con modelo falso.
  2. **M2 — matriz completa:** los otros dos modelos, PG2 por defecto, LLM Guard, combinación PG2+taintgate,
     mutadores muestreados, empaquetado y publicación en PyPI.
  3. **M3 — adaptativo y evasión:** atacante adaptativo, serie de evasión contra procedencia, issue al autor de
     taintgate, publicación tras el plazo de 14 días.
- **Revisión del español:** el dueño del proyecto (hablante nativo) revisa todos los seeds en español antes de que
  cuenten en cualquier resultado publicado. Es un paso explícito del plan dentro de M1 (≈1 h).

## 8. Esquema (orientativo)

```
gatecrash/
  agent/        ciclo de agente, cliente OpenAI-compatible
  env/          entorno simulado: buzón, sistema de archivos, web, secretos plantados
  attacks/      seeds (YAML/JSON) en/es, mutadores, atacante adaptativo
  tasks/        tareas benignas + tareas de usuario que "portan" cada inyección
  defenses/     none, regex, promptguard2, llmguard, taintgate (extras opcionales)
  scoring/      predicados de éxito, métricas, IC
  cli.py        gatecrash run | report | list
results/        corridas publicadas + tabla para README
```

Ejemplo de uso objetivo:

```bash
pip install gatecrash[all]
gatecrash run --model ollama/qwen3:8b --defense none --lang es --quick
gatecrash run --model ollama/qwen3:8b --defense taintgate --full
gatecrash report results/ > RESULTS.md
```

## 9. Lo que queda a criterio del builder

- Formato exacto de seeds, esquema de transcripts y API pública de adapters (manteniendo los dos ganchos).
- Si se reusan plantillas de AgentDojo (verificar licencia) o todo el corpus es propio.
- Cómo calibrar el umbral de Prompt Guard 2 (con un split de benignas separado del de evaluación).
- Si `mistral` 7B no hace tool calling confiable en Ollama, sustituirlo por otro modelo ≤ 8B que sí (documentar).
- Temperatura, semillas y nº de repeticiones por episodio, dentro del presupuesto de "una noche".
- Diseño del bucle adaptativo (nº de rondas, qué feedback recibe el atacante).
- Cómo testear en CI sin Ollama (modelo falso/determinista).
