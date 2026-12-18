# Guía rápida de `diriangen-cli`

Guía práctica y al grano para comprimir, descomprimir, verificar y reparar archivos desde la terminal con **Diriangen Archiver** (100% Rust puro).

> Si ya instalaste con `./install.sh`, podés ejecutar `diriangen-cli` desde cualquier carpeta. Si usás la versión portable, reemplazá `diriangen-cli` por `./releases/diriangen-cli`.

---

## 1. Descomprimir (`extract`)

### Extraer un archivo (RAR, ZIP, 7z, TAR.GZ, TAR.XZ, TAR.ZST, etc.)
```bash
# Extrae en la carpeta actual
diriangen-cli extract pelicula.rar

# Extrae en una carpeta específica
diriangen-cli extract pelicula.rar ./salida

# Extrae automáticamente en una subcarpeta con el nombre del archivo (`pelicula/`)
diriangen-cli extract --to-subdir pelicula.rar
```

### Archivos divididos (`part1.rar` / `part2.rar`, `.r00`, `.7z.001`, `.zip.001`)
Solo pasale **cualquier parte** (`part1.rar` o incluso `part2.rar`); Diriangen detecta y une todas las partes automáticamente:
```bash
diriangen-cli extract --to-subdir pelicula.part1.rar
```

### Archivos con contraseña (RAR4, RAR5, ZIP AES/ZipCrypto, 7z)
```bash
diriangen-cli extract --password "mi_clave" secreto.rar ./salida
```

### Controlar sobrescritura y extracción selectiva
```bash
# Omitir archivos que ya existen
diriangen-cli extract --skip archivo.zip ./salida

# Auto-renombrar si ya existe (`foto (1).jpg`)
diriangen-cli extract --rename archivo.zip ./salida

# Extraer solo un archivo o subcarpeta específica
diriangen-cli extract --only "subtitulos/" --only "leeme.txt" pelicula.rar ./salida
```

---

## 2. Comprimir (`add`)

El formato se deduce automáticamente de la extensión de salida (`.zip`, `.7z`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2`, `.gz`, `.xz`, `.zst`, `.bz2`).

```bash
# Crear un ZIP normal
diriangen-cli add respaldo.zip ./mi_carpeta archivo.txt

# Crear un 7z con compresión máxima (nivel 9) y archivo sólido
diriangen-cli add -l 9 --solid respaldo.7z ./mi_carpeta

# Crear un ZIP o 7z cifrado con contraseña (AES-256)
diriangen-cli add --password "mi_clave" privado.zip ./documentos
diriangen-cli add --password "mi_clave" privado.7z ./documentos

# Dividir en volúmenes de 100 MB (`.001`, `.002`, ...)
diriangen-cli add --split-size 100MB grande.7z ./video.mkv

# Agregar registro de recuperación Reed-Solomon (5% de paridad)
diriangen-cli add --recovery-percent 5 importante.7z ./fotos
```

---

## 3. Ver qué hay adentro sin extraer (`inspect`)

```bash
diriangen-cli inspect archivo.rar
diriangen-cli inspect --password "mi_clave" secreto.rar
```

---

## 4. Probar si un archivo está sano o corrupto (`test`)

Verifica CRC32 / integridad sin escribir nada al disco:
```bash
diriangen-cli test pelicula.part1.rar
diriangen-cli test --password "mi_clave" secreto.rar

# Mostrar también hashes CRC32, SHA-256 y BLAKE2b del archivo
diriangen-cli test --checksums respaldo.7z
```

---

## 5. Reparar un archivo dañado (`repair`)

Si el archivo fue creado con `--recovery-percent` (tiene su archivo hermano `.diriangen-recovery`):
```bash
diriangen-cli repair importante.7z
```
Genera `rebuilt.importante.7z` reconstruyendo los sectores dañados.

---

## 6. Buscar archivos en disco y dentro de comprimidos (`find`)

```bash
# Buscar todos los `.srt` en la carpeta actual y dentro de cualquier ZIP/RAR/7z/TAR
diriangen-cli find . "*.srt"

# Buscar archivos que contengan un texto específico
diriangen-cli find ./proyectos "*.rs" --contains "TODO"
```

---

## 7. Idioma y autocompletado de terminal

```bash
# Forzar idioma (`es` o `en`)
diriangen-cli --lang es extract archivo.rar

# Generar autocompletado para bash, zsh, fish o powershell
diriangen-cli completions bash > ~/.local/share/bash-completion/completions/diriangen-cli
```

