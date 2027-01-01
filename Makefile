.PHONY: reproduce check test scan bench report vectors

# Everything, in order. Timing steps run alone so that nothing competes with them.
reproduce: test scan bench report

check:
	cargo fmt --all --check
	cargo clippy --locked --workspace --all-targets -- -D warnings

test:
	cargo test --locked --workspace
	python3 -m unittest discover benches

# Is the "tampered" case really the slowest junk?
scan:
	cargo run --locked --release -p pq-bench --bin tamper_scan

bench:
	cargo run --locked --release -p pq-bench --bin measure > results/samples.csv
	cargo run --locked --release -p pq-bench --bin sizes > results/sizes.csv

report:
	python3 benches/report.py

# Download the official test vectors again.
vectors:
	python3 schemes/tests/vectors/fetch.py
