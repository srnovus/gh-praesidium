# Apps con IA, agentes y MCP

Orientado por OWASP Top 10 para LLM 2026 y para aplicaciones agénticas.

**Parte de esta idea:** a la IA la van a engañar tarde o temprano. La protección está en lo que se le permite hacer.

## App que llama a una IA
- La llave vive en el servidor, con límite de gasto y de uso por usuario.
- La respuesta es texto sin confianza: no va directo a SQL, HTML, comandos ni `eval`.
- Si necesitas datos con forma fija, valida la respuesta contra un esquema.
- No pongas secretos ni reglas de permiso en el prompt. Se pueden extraer.
- Envía solo los datos necesarios. Revisa qué guarda el proveedor.
- Búsqueda sobre documentos: filtra por permisos **antes** de darle resultados a la IA.
- Las imágenes o enlaces en la respuesta pueden sacar datos. Limita los dominios.

## Agentes
- Cada herramienta con el permiso mínimo: lectura separada de escritura.
- Los permisos son los del usuario que pide, no los de una cuenta maestra.
- Confirmación humana para pagar, borrar, enviar, publicar o cambiar permisos. Muestra los datos exactos.
- Peligro alto cuando se juntan tres cosas: lee contenido de afuera, tiene datos privados y puede enviar información. Quita una.
- Límite de pasos, tiempo y dinero. Un botón para detenerlo.
- La memoria se puede envenenar: guarda de dónde vino cada dato.
- Registra cada acción, sin secretos.

## Servidores MCP
- **Al usar uno:** versión fija, fuente conocida y leer qué herramientas ofrece. Su descripción también puede traer instrucciones.
- **Al crear uno:** valida argumentos en el servidor, autentica si es remoto, no reenvíes el token del usuario a otros servicios, limita direcciones internas y escucha solo en 127.0.0.1 si es local.

## Skills y archivos de instrucciones
Lee completo un skill ajeno antes de instalarlo, incluidos los scripts. Desconfía de texto invisible, descargas que se ejecutan y pedidos de ocultarle algo al usuario.

## Código escrito por IA
Revisa: paquetes que no existen, funciones inventadas, comprobaciones de permiso con "TODO", errores que se callan, reglas de base de datos abiertas para que "funcione", y pruebas cambiadas para que pasen.
