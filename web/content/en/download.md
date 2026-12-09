---
title: Get Secure My Website
linkTitle: Get it
seoTitle: "Download Secure My Website for Windows, macOS, Linux"
description: "Get Secure My Website, the security headers checker with a desktop window and a command line, for Windows, macOS and Linux. Free and open source, GPL-3.0."
lead: "Two programs come together: `secure-my-website-desktop` is the window and `secure-my-website` is the command line. Both are free."
---

## Download a release

Every release is on the [releases page on GitHub](https://github.com/donislawdev/Secure-My-Website/releases/latest). It has an archive for each program and system, and for Windows also an installer, the `.msi`, that puts the window in the Start menu and `secure-my-website` on the `PATH` for every account on the computer. The Windows programs and the installer are signed, and the macOS programs are signed and notarised by Apple. Which file to take, and how to check what you downloaded, is under [Download and run](https://github.com/donislawdev/Secure-My-Website#download-and-run) in the README.

You can also build the programs from source, as shown below.

## What each system needs

- **Windows 10 or 11, x64.** The window uses the Microsoft Edge WebView2 Runtime. Windows 11 includes it, and Microsoft has installed it on nearly every Windows 10 device. If the window does not open, install the runtime from [Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/).
- **macOS 11 or newer, Apple silicon.** The window uses the web view that comes with the system.
- **Linux x64 with glibc 2.35 or newer, such as Ubuntu 22.04.** The window uses WebKitGTK 4.1 and GTK 3, which current desktop distributions provide.

The command line needs nothing else on any system.

## Build it from source

You need [Rust](https://rustup.rs/), [Node.js](https://nodejs.org/) 26 and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your system. The Rust version is pinned in the repository, so rustup installs the right one, and every dependency is locked.

```
git clone https://github.com/donislawdev/Secure-My-Website
cd Secure-My-Website
npm ci --ignore-scripts
npm run desktop                                          # start the window from source
npm run desktop:build                                    # the window: target/debug/secure-my-website-desktop
cargo build --locked --release -p secure-my-website-cli  # the command line: target/release/secure-my-website
```

From source, `cargo run --locked -p secure-my-website-cli --` takes the place of `secure-my-website` in every command on this site.

## Try it without a real site

The repository has a small local server with deliberately missing headers:

```
cargo run --locked -p header-audit --example local_fixture
```

It prints an address on your own machine. Check it in the window or the command line. It uses plain HTTP, so HTTPS transport is {{< program "status.warning" >}}. Add `/redirect-loop` to the address to see a redirect that comes back to itself, `/no-content` to see the page checks not applicable on an empty response, or `/not-modified` to see what a `304` answer leaves open. Stop the server with Ctrl+C.

Next: [your first check](/docs/getting-started).
