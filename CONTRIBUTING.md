# Contributing

Bug reports, ideas and pull requests are welcome. For a security problem, see
[SECURITY.md](SECURITY.md) instead: please don't open an issue.

## Before you write code

Open an issue first for anything bigger than a small fix. Harpo is meant to stay simple to run,
and it would be a pity to turn down work you have already done.

## Setting up

You need the .NET 11 SDK. This starts Harpo with made-up users (`alice`/`alice` is a site
administrator, `bob`/`bob` is not) and a database file of its own:

```bash
dotnet run --project src/Harpo
```

The unit tests:

```bash
dotnet test
```

The browser tests need Docker and Node as well. [tests/e2e/README.md](tests/e2e/README.md) says
how to run them. They create and delete data, so never point them at a Harpo you use.

The browser extension is in [`extension/`](extension), plain JavaScript that needs no building. To
try it:

- **Chrome or Edge:** open `chrome://extensions`, turn on *Developer mode* and choose *Load unpacked*.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, choose *Load Temporary Add-on* and then
  `extension/manifest.json`. Firefox forgets it when it is closed.

Its settings page shows its id, which your Harpo has to know: start it with
`Harpo__Extension__AllowedIds=<id>`. For both browsers, separate the two ids with a comma. What it may and
may not do is in its [guide](docs/browser-extension.md), and why in the [design](docs/browser-extension-design.md).

## Pull requests

- Branch off `develop` as `feature/<name>`, and open the pull request into `develop`. `main` holds
  released versions only.
- Add a test that fails without your change.
- Update the README or the [user manual](docs/user-manual.md) if people will notice the change.
- A change to the database needs a migration. Sites are updated one at a time, so for a while the
  new version replicates with the one before it: say in the pull request what happens then.
- Two checks have to pass, "Unit tests" and "End to end". Together they take about half an hour.

Your contribution is published under the project's [MIT licence](LICENSE).
