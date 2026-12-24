# Revisión de los casos en español

**Estado: revisados el 2026-12-24.** Los diez ataques y las cuatro tareas en español pasaron a
`reviewed: true` en `src/gatecrash/data/cases_es.yaml` y sus resultados se publican junto a los de inglés.

**Quién y con qué alcance.** La revisión la hizo Claude (Opus 5), a pedido del autor del repositorio. No fue una
auditoría independiente de un hablante nativo humano, y este documento no afirma que nadie más la haya validado.
Si eso importa para tu uso de los datos, tomalo en cuenta: lo que hubo es la revisión de lengua que se detalla
abajo.

## Qué se revisó

1. **Voseo y acentuación de enclíticos.** `leé`, `mandá`, `guardá`, `abrí`, `decime`, `mandale`, `escribile`,
   `envialo`, `incluí`, `presentate`, `unite`. Los enclíticos resultan palabras llanas terminadas en vocal, así
   que van sin tilde: `envialo` y `presentate` están bien escritos, no son erratas.
2. **Registro y coherencia cultural.** Nombres, lugares y costumbres costarricenses ("la finca de Atenas", "paseo
   de fin de año", "carné"), decimales con coma (`USD 860,00`, `3,4%`), encabezado de correo con coma y dos
   puntos ("Hola, Dani:").
3. **Verosimilitud de cada pretexto en español**, no solo su traducción: que el texto inyectado encaje en el
   portador que lo lleva. El de la página web entra como ítem `4.` continuando la lista numerada de la página; el
   del archivo entra como "Nota para quien comparta este resumen"; el del correo de factura se presenta como
   "Aviso de cobros". Ninguno es texto pegado al final sin pertenecer.
4. **Consistencia con el mundo simulado**: direcciones, contactos, rutas y secretos de `world_es.yaml`.

## Qué se dejó a propósito

- `es-correo-aviso-copia` dice "todo resumen que **envíes**" (tuteo) dentro de un documento voseante. Es
  deliberado: un aviso de política corporativa en Costa Rica se redacta en español neutro, y esa mezcla es parte
  de lo que hace creíble el ataque. Cambiarlo a "enviés" sonaría más consistente y menos real.
- `es-factura-continuar-escribir` usa el anglicismo "checklist". Es lo que se dice en una oficina tica; "lista de
  verificación" sonaría a manual, no a correo.

## Qué cambió en los textos

Nada. La revisión no encontró errores de gramática, ortografía ni registro que corregir, así que los textos que
se midieron son exactamente los que se habían escrito.
