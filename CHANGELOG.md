# Changelog

Notable changes to Secure My Website, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- HTTPS transport now tells you when the site's certificate is close to its expiry date. It says
  Worth a look once automatic renewal should already have replaced the certificate, and To fix when
  only days or hours are left. The limits depend on how long the certificate was issued for, so
  short-lived certificates do not trigger false alarms. The technical details also show the date
  the certificate is valid from.

## [0.2.0] - 2026-12-09

The first release, so there is no earlier version to compare it with. What the program does, how to
run it and what it does not do yet are in the
[README](https://github.com/donislawdev/Secure-My-Website#readme) and on
[securemywebsite.donislawdev.com](https://securemywebsite.donislawdev.com/).

Later releases list here what changed since the one before.

[Unreleased]: https://github.com/donislawdev/Secure-My-Website/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/donislawdev/Secure-My-Website/releases/tag/v0.2.0
