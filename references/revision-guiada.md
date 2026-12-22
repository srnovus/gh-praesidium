# Revisión guiada

Lo que un escáner no detecta. Busca las rutas y funciones con una búsqueda de texto, y lee solo esos archivos. Empieza por dinero, administración y datos personales.

## Permisos
- Haz una lista: ruta, quién debería entrar, dónde se comprueba. Una fila sin comprobación es un hallazgo.
- Con un ID ajeno en la dirección o el cuerpo, ¿devuelve o cambia el dato de otro?
- ¿El rol, la empresa o el dueño vienen del navegador? Deben salir de la sesión.
- ¿Se puede mandar un campo extra, como `rol` o `saldo`, y que se guarde?
- ¿Ocultar un botón es la única protección?
- Revisa también exportaciones, archivos, tareas programadas, GraphQL y tiempo real.

## Login y sesiones
- ¿Hay límite de intentos por cuenta y por IP?
- ¿El mensaje revela si un correo existe?
- El enlace para recuperar la cuenta: azar criptográfico, un solo uso, vence pronto.
- Al cambiar la contraseña, ¿se cierran las otras sesiones?
- Cookies con HttpOnly, Secure y SameSite. ¿El token está en localStorage? Un XSS lo roba.
- JWT: algoritmo fijo, firma, vencimiento, emisor y destinatario.
- Entrar con Google o similar: `state`, PKCE y direcciones de retorno exactas.

## Lógica del negocio
- Precio, descuento, impuesto y total: ¿los calcula el servidor?
- Cantidades negativas, cero, decimales o enormes.
- Dos peticiones al mismo tiempo: ¿gastan dos veces el saldo, cupón o inventario? Usa transacción o bloqueo.
- ¿Se puede saltar un paso, como confirmar sin pagar?
- Webhook repetido, viejo o con firma falsa.
- Anular, devolver o reimprimir: ¿quién puede y queda registrado?

## Archivos y abuso
- Tipo comprobado por contenido, tamaño máximo, nombre nuevo y guardado fuera de la carpeta pública.
- ¿Qué pasa si alguien llama mil veces a lo que envía correos, SMS o usa IA?

## Cómo reportar
Archivo y línea, qué puede hacer un atacante en una frase, y el cambio exacto. Marca **confirmado** si seguiste el camino completo en el código, o **por confirmar** si no.
