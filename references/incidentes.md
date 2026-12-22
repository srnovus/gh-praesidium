# Emergencia

Calma y en orden. Pregunta qué pasó, cuándo y qué sistema es. Las acciones con efecto las confirma el usuario.

## Se filtró una llave o contraseña
1. **Cámbiala ya** en el servicio de origen. Borrarla del código no sirve si alguien la vio.
2. Si cambiarla tumba producción: crea la nueva, actualiza, comprueba y revoca la vieja. Si hay uso indebido activo, revoca primero.
3. Revisa los registros del servicio desde el día en que se expuso: accesos, cobros, usuarios o llaves nuevas.
4. Busca dónde más se usaba.
5. Sácala del código. Limpiar el historial de Git es opcional y delicado: afecta a todos los que tienen copia.
6. Corre `escanear --todo` con Gitleaks instalado.

## Entraron al sistema
1. **Contén:** corta el acceso afectado. No apagues ni borres todavía, porque se pierde evidencia.
2. **Guarda evidencia:** copia de registros, del disco si se puede, y horas exactas.
3. **Alcance:** qué cuentas, qué datos y desde cuándo.
4. **Cambia** contraseñas, llaves y sesiones desde un equipo limpio.
5. **Recupera** desde un respaldo anterior al ataque y cierra la entrada antes de volver a publicar.
6. **Avisa:** si hubo datos personales o dinero, consulta pronto a un abogado y a los proveedores. Los plazos cambian por país.

Un ataque serio necesita a un especialista en respuesta a incidentes. Dilo con claridad.

## Después
Una página: qué pasó, por qué, qué se cambió y qué lo habría detectado antes.
