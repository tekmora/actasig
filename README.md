# ActaSig

ActaSig assembles task evidence into reproducible review packs and checks whether a decision applies to the recorded work.

[![Source preview](https://img.shields.io/badge/status-Source%20preview-24334a?style=for-the-badge)](ROADMAP.md)
[![Guide](https://img.shields.io/badge/guide-read-155e75?style=for-the-badge)](https://tekmora.github.io/actasig/)
[![EUPL 1.2](https://img.shields.io/badge/license-EUPL%201.2-485475?style=for-the-badge)](LICENSE)

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/readme-phone.png">
  <img src="docs/assets/readme.png" width="100%" alt="ActaSig — task evidence and signed reviews. A gilt review seal beside a stack of bound records.">
</picture>

**[Run the local checks](GUIDE.md)** · [Roadmap](ROADMAP.md) · [Contribute](CONTRIBUTING.md)

## Start here

Run from the root of a source checkout with Go 1.25 or newer.

```sh
cd tools/task-evidence-librarian
go test -p 2 ./...
```

## Example

A reviewer receives two captures of the same task. Compare the pack contents before signing. If an input changes after review, the decision should no longer apply to that pack.

## Related projects

[Go](https://go.dev/) · [Helm](https://helm.sh/) · [Kubernetes](https://kubernetes.io/)

## Name

ActaSig (AK-tah-sig) combines acta, recorded proceedings, with signature.

## License

[European Union Public Licence 1.2](LICENSE)

The four illustrations in `docs/assets/` come from [Lineamentum](https://github.com/plurano/lineamentum) and use [EUPL-1.2](LICENSES/EUPL-1.2.txt). The licence excludes project names and logos.
