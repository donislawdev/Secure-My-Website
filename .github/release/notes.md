## Download

`secure-my-website` is the command line and `secure-my-website-desktop` the window, one archive for each
system: Windows x64, macOS on Apple silicon and Linux x64. What each needs, and how to start it, is under
[Download and run](https://github.com/donislawdev/Secure-My-Website#download-and-run).

Every release but a release candidate also has a Windows installer with both programs, the `.msi`, for
every account on the machine: it puts the window in the Start menu and `secure-my-website` on the system
`PATH`.

The Windows programs, and the installer where there is one, are signed, with a timestamp. The macOS
bundles are signed and notarised by Apple, with the ticket stapled inside, so keep each `.app` and the link
next to it together. The Linux programs are not signed.

## Check what you downloaded

The four files whose names start with `verify-` are for checking a download, and sit together at the end
of this list. Compare an archive with `verify-SHA256SUMS.txt`, or ask for the statements made about it:

<!-- verify-commands -->

The first works for every file, the next two for every archive, and the last two for the Linux archives
and the bill of materials, `verify-secure-my-website_VERSION.spdx.json`. What each one answers, and why a
signed archive needs `--predicate-type`, is under
[Checking a download](https://github.com/donislawdev/Secure-My-Website#checking-a-download).
