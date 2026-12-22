# Diseñar

Pregunta solo lo que no puedas deducir. Máximo 3 preguntas.

1. **Qué se protege:** dinero, datos personales, cuentas, archivos, reputación.
2. **Quién entra:** visitante, usuario, empleado, administrador, otra empresa, sistema externo, agente de IA.
3. **Por dónde entra:** formularios, API, archivos, webhooks, correos, integraciones, texto que lee una IA.
4. **Qué puede salir mal,** para cada entrada:
   - Hacerse pasar por otro
   - Cambiar un dato que no le toca
   - Negar que hizo algo
   - Ver datos ajenos
   - Tumbar el servicio o disparar la cuenta
   - Obtener más permisos
5. **Decisión:** evitarlo, reducirlo, o aceptarlo y dejar escrito quién lo aceptó.

## Decisiones que conviene tomar desde el inicio

- **Permisos:** tabla de rol contra acción. Lo que no está permitido, está prohibido.
- **Varias empresas en el sistema:** el identificador de empresa sale de la sesión, nunca de lo que envía el navegador. Va en todas las consultas.
- **Login:** servicio o biblioteca conocida antes que uno propio. Segundo factor para administradores.
- **Pagos:** la tarjeta la maneja el proveedor. No la guardes ni la registres.
- **Datos personales:** guarda lo mínimo, define cuándo se borran y quién los consulta. Para obligaciones legales, sugiere un abogado local.
- **Registro:** quién hizo qué y cuándo en acciones de dinero, permisos y borrados.
- **Respaldos:** automáticos, fuera del servidor y con una restauración probada.

## Entrega

Una tabla con riesgo, gravedad, decisión y cómo se prueba. Máximo 10 filas, primero lo que más duele.
