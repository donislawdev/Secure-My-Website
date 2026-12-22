# Fuzz targets

A fuzzer feeds the program inputs nobody thought of and watches which of them take it somewhere
new in its code. Here it feeds everything that reads what somebody else wrote: the responses of a
site, the answers of its name servers, its certificate, its sitemaps, a saved report, a project, a
list of addresses, and whatever a person types.

What must hold whatever they say is in [`promises.rs`](../src/fuzzing/promises.rs). For example: the
report of any response is written in every format, the saved one opens again and says the same, and
nothing a site says becomes an element of the HTML report or moves the cursor of a terminal.

## When it runs

[`fuzz.yml`](../../../.github/workflows/fuzz.yml) gives every target a minute on a pull request that
changes the engine, and longer once a week. The inputs in `seeds` are where each run starts, and
`cargo test` asks them on Windows, Linux and macOS with every change.

The command line itself is not a target here. Its arguments, and damaged copies of every file it
reads, are drawn by [`hostile_input.rs`](../../../apps/cli/tests/cli_contract/hostile_input.rs), a
test that runs the real program. The same workflow gives it new ones.

## When it finds something

The run is red, says which promise broke and keeps the input under **Artifacts** on its page.

1. Save the input in `seeds/<target>` under a name that says what it shows. A shorter one is
   better, and most of them can be read and edited as text.
2. Run `cargo test -p header-audit fuzzing`. It fails the same way.
3. Fix the code and leave the input where it is.

## Running it yourself

libFuzzer needs Linux and a C++ compiler. The compiler of the project is enough, a nightly one is not
needed.

```sh
python3 .github/scripts/fuzz.py install ~/.local/bin
python3 .github/scripts/fuzz.py run --seconds 60 response dns
```

## A new target

Add a function to [`fuzzing.rs`](../src/fuzzing.rs) and to its list, a file in `fuzz_targets`, a
`[[bin]]` in `Cargo.toml`, at least one input in `seeds`, and the files its words come from in
`fuzz.py`. A test says which of them is missing.
