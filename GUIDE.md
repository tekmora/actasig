# ActaSig · Run the local checks

Run from the root of a source checkout with Go 1.25 or newer.

```sh
cd tools/task-evidence-librarian
go test -p 2 ./...
```

## How it works

### Collect

Record the task inputs and their provenance. Keep live evidence and credentials outside the repository.

### Compile

The Go librarian prepares a review pack. The canonical JSON fixtures let different readers compare the same bytes.

### Review

Verify a decision against the recorded pack. A receipt belongs to one set of inputs. Keep signing authority separate from collection.

## Example

A reviewer receives two captures of the same task. Compare the pack contents before signing. If an input changes after review, the decision should no longer apply to that pack.

## Design references

[Go](https://go.dev/) · [Helm](https://helm.sh/) · [Kubernetes](https://kubernetes.io/)

[Roadmap](ROADMAP.md) · [Project home](README.md)

## Build the command

From the repository root, run `make verify-all` with Go, Python 3 and OpenSSH installed. The checks compare the local JSON vectors to the digest in [PIN.json](testdata/canonical-json/PIN.json), exercise error cases and run the Go tests.

```sh
cd tools/task-evidence-librarian
go build -o actasig .
./actasig compile -help
./actasig prepare-review -help
```

Use the [compiler tests](tools/task-evidence-librarian/compile_test.go) for examples of accepted and rejected inputs. The command keeps its existing signature namespaces so previously issued records remain identifiable.

The storage canary is planned separately. This source preview contains the local tool and its test vectors. It does not install a cluster controller or provide a signing identity.
