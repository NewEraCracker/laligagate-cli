# patchpe

A small Go tool that rewrites the OS and subsystem version fields in a Windows PE executable (.exe or .dll) to a version you choose, 6.2 by default.

## Requirements

- Go 1.22 or newer

## Build

```sh
go build -o patchpe .
```

## Usage

```sh
patchpe [flags] <file>
```

| Flag | Default | Description |
|------|---------|-------------|
| `-version` | `6.2` | Target version in `major.minor` form |
| `-checksum-only` | `false` | Only recalculate the PE checksum, leaving version fields unchanged |
| `-no-backup` | `false` | Skip creating a `.bak` copy of the original file |

### Examples

Patch a file to 6.2 and keep a backup:

```sh
patchpe app.exe
```

Patch a file to 6.2 without a backup:

```sh
patchpe -no-backup app.exe
```

## Behaviour

- Checks for the `PE\0\0` signature and a valid Optional Header magic (PE32 or PE32+) before writing anything.
- Writes the backup as `<file>.bak` using exclusive creation, so an existing backup is never overwritten. Delete the old `.bak` if you want a fresh one.
- Patches both the OS version and the subsystem version fields.
- Reads the fields back after writing and reports an error if they do not match.

## Warnings

- The tool modifies files in place. Test on a copy first.
- Changing these fields only changes what the header claims. It does not make the binary compatible with older systems if it uses APIs those systems lack.
- Some files are signed. Modifying a signed binary invalidates its signature.
