.PHONY: verify-all
verify-all:
	python3 -B tools/canonical_vectors.py check
	python3 -B tools/canonical_vectors.py selftest
	cd tools/task-evidence-librarian && go test -mod=readonly -p 2 ./...
