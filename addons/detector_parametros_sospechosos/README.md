# Detector de parámetros sospechosos

Señala los parámetros que merece la pena probar y para qué: IDOR, SSRF, redirección abierta, lectura de archivos, inyección, deserialización, manipulación de importes…

- **Solo**: activo, vigila lo que pasa por el proxy y lo apunta en **Depurar**. Avisa una vez por ruta y parámetro.
- **A mano**: clic derecho → **Olfatear parámetros**.

Mira el nombre y el valor en la URL y en el body (formulario o JSON). Son pistas para ordenar el trabajo, no hallazgos. No modifica ni envía nada.
