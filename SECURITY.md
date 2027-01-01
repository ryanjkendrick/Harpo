# Security

## Reporting a problem

**Please don't open an issue for a security problem.** Report it privately with
**[Report a vulnerability](https://github.com/ryanjkendrick/Harpo/security/advisories/new)**
(on the repository's *Security* tab). Only you and the maintainer can read it there.

These help:

- the version (the image tag) and how people sign in: accounts kept in Harpo, Active
  Directory or single sign-on
- for the browser extension: its version, and the browser and its version
- what somebody could do with it, and what they need first: nothing, an account, a role in a
  vault, access to the server
- the steps to see it, on an installation of your own with made-up data

Leave out real passwords, master keys and database files. This is a small project, so an answer
may take a few days. Please keep the problem to yourself until a fix is out; the release notes
will credit you if you like.

## Versions that get fixes

Fixes go into the newest release only, of Harpo and of the browser extension. For Harpo that is
the one `ryanjkendrick/harpo:latest` points to. If you pin a line such as `:0.12`, change the tag when a new line comes out.

## What Harpo protects against, and what not

The README has the [security model](README.md#security-model-read-this). Some things are known
and described there: whoever runs the server and has the master key can read the passwords in it,
for example. A way around anything it promises is a security problem.
