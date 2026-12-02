# AGENTS.md — githidecrypt

## Qué es este proyecto

githidecrypt es una capa de cifrado client-side sobre Git.

Objetivo principal:
- El repositorio remoto debe ser **completamente opaco**.
- Nombres de archivos, contenido, mensajes de commit, nombres de ramas y metadatos deben ir cifrados.
- Cada archivo local debe tener su correspondiente archivo cifrado individual en el remoto (no un solo packfile gigante).
- Localmente debe ser **transparente**: se usan los comandos normales de Git (`git add`, `git commit`, `git push`, `git pull`, etc.).
- Diseñado para que agentes de IA puedan trabajar sin comandos especiales.

## Requisitos técnicos

- Lenguaje: **Go** (preferentemente puro, sin CGO si es posible).
- Cifrado: ChaCha20-Poly1305 (AEAD).
- Derivación de clave: Argon2id.
- Debe funcionar en Linux (probado en Nobara/CachyOS).
- Debe integrarse con Git normal (preferentemente mediante remote helper, filtros clean/smudge o un wrapper transparente).
- Un archivo local = un archivo cifrado en remoto (con nombre y contenido cifrados).
- La clave vive solo en local. El remoto nunca la ve.

## Arquitectura deseada

1. **Capa de cifrado por archivo**
   - Cada blob, tree, commit y nombre de archivo se cifra individualmente.
   - Mantener la estructura de objetos de Git pero con contenido opaco.

2. **Transparencia local**
   - Idealmente mediante un `git remote helper` (`git-remote-githidecrypt`) o filtros.
   - Los agentes de IA deben poder hacer `git add . && git commit && git push` sin saber que existe cifrado.

3. **Inicialización**
   - Comando para inicializar un repo cifrado (generar/derivar clave, configurar remote, etc.).

4. **Seguridad**
   - Autenticación fuerte (AEAD).
   - Nonces únicos.
   - No filtrar información de nombres ni estructura.

## Qué debe generar la IA

- Código completo en Go.
- `go.mod` y dependencias mínimas.
- Instrucciones de instalación y uso.
- Tests básicos.
- README.md claro.
- Licencia MIT.
- Ejemplo de flujo completo (init → add → commit → push → clone en otra máquina).

## Restricciones

- No usar soluciones existentes tipo git-remote-gcrypt, gocryptfs o git-crypt como base (se puede estudiar, pero se debe implementar propio).
- Priorizar simplicidad y control total.
- El remoto solo debe ver archivos cifrados individuales + metadatos cifrados.