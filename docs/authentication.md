# Authentication

Raeva reads repository credentials from `<server>` entries in Maven's
`~/.m2/settings.xml` and from `[[auth]]` in the project `raeva.toml` and
the user `config.toml`. In CI, interpolate `settings.xml`:

```xml
<settings>
  <servers>
    <server>
      <id>raeva</id>
      <username>${env.RAEVA_USER}</username>
      <password>${env.RAEVA_TOKEN}</password>
    </server>
  </servers>
</settings>
```

A registry that ignores the username still needs a non-empty one, such as
`token`: raeva refuses an empty one.

The `<server>` id must match the id of the repository the credential is
for. Declare that repository in the project's `pom.xml`:

```xml
<repositories>
  <repository>
    <id>raeva</id>
    <url>https://repo.example/maven/</url>
  </repository>
</repositories>
```

or in `raeva.toml`:

```toml
[[repositories]]
id = "raeva"
url = "https://repo.example/maven/"
snapshots = true
```

Either one adds to Maven Central. A POM `<repository>` serves SNAPSHOTs
unless it turns them off, but a `raeva.toml` entry serves them only with
`snapshots = true`; leave that line out for a registry of releases only. Maven does not read `raeva.toml`: a
repository declared only there is available to raeva alone. Declare it in
`pom.xml` or a `settings.xml` profile when `mvn` must use it. A `<server>`
whose id no declared repository or mirror has is never used.

Hints name `<ID>_USER` and `<ID>_TOKEN`: the repository id in upper case,
with every character other than a letter or digit turned into `_`, and
`REPO_` in front when it does not start with a letter.
`corp-releases` reads `CORP_RELEASES_USER` and `CORP_RELEASES_TOKEN`. An
unset variable stays as written. The repository refuses that literal text.
`raeva sync` and `raeva doctor` name the variable.

A `<server>` can hold a bearer token as Maven reads it: a
`<configuration><httpHeaders><property>` named `Authorization` with the
value `Bearer <token>`. Passwords encrypted with `mvn --encrypt-password`
are decrypted with the master password in `~/.m2/settings-security.xml`,
or in the file a command-line `-Dsettings.security` names, as in Maven. A
security file raeva cannot read decrypts nothing, as in Maven. A
password that cannot be decrypted is dropped with `CREDENTIAL_DROPPED`. A
`<server>` with a username whose password is dropped gives no credential
for its id, and an `[[auth]]` entry without an id does not answer in its
place, so unless a `raeva.toml` or `config.toml` entry has the id, a
repository that allows anonymous reads still serves the sync, as for
Maven. A bearer token on that `<server>` is still sent. A `<server>` left
with no credential fields is skipped, as below. A proxy whose password is
dropped gets no credentials.

A credential in the URL (`https://user:pass@host/`) is refused (exit 3).
`raeva.lock` would record it. Keep secrets out of a committed `raeva.toml`.
`raeva` never prompts for credentials.

## Precedence

After mirror substitution, Raeva takes one complete credential from the
first source that has one:

1. The project `raeva.toml` entry with the id of the repository or mirror.
2. The user `config.toml` entry with that id.
3. The `settings.xml` `<server>` with that id: the first, as in Maven, when
   several have it, even when it carries no credential. In the Maven 3.10
   mode a server also has each id its `<aliases>` list, in its place in the
   file. Maven likewise keeps the first mirror and the first active proxy
   of an id, a proxy without an `<id>` having `default`.
4. The first `[[auth]]` entry without an id whose `urls` take the URL,
   from `raeva.toml`, then `config.toml`.

An `[[auth]]` entry holds a `username` and a `password` (Basic), a `token`
alone (bearer), or none of the three; any other mix, or an empty value,
is an error (exit 3) when raeva reads the file, which the error names
with the entry. A `<server>` with only some of them fails the request
that would use it, except one with a username whose password was dropped
(above). Fields are never combined across sources.
An entry with an id but no credential fields, such as a `<server>` with
only deploy settings, is skipped.

A request through a mirror uses the mirror's id and endpoint. A mirror
without an id takes the repository's id when both have the same scheme,
host and port.

When raeva itself fetches, in `raeva sync` (`--frozen` and `--build`
included), `raeva mvn`, `raeva lock verify --download`, `raeva export-m2`
and `raeva doctor`, and in the check that `raeva sbom`, `raeva vuln` and
`raeva export-checksums` make when the project's POMs changed since the
lock, an entry with an id goes to any repository with that id that your
configuration or the project's own POMs declare, as in Maven 3.9, wherever
it points, unless its `[[auth]]` entry lists `urls` (below), your
`config.toml` declares the id, or the repository has a fetched POM's trust
([Repositories and mirrors](configuration.md#repositories-and-mirrors)).
In a [recorded build](offline-builds.md#locked-plugins) Maven's own
requests during the build go where Maven sends credentials; raeva's
requests before and after it, which fetch again each file the build
added, follow the rules here.

An entry in your `config.toml` with an id and no `urls` stays, in both
Maven modes, with the origins (scheme, host and port) of the
`[[repositories]]` and `[[mirrors]]` your `config.toml` declares with that
id. Another path on the same origin is the same origin, and a declaration
of `central` at either of Maven Central's URLs covers both. A repository
or mirror with the id at another origin, whoever declares it, gets nothing
from the entry, and nothing else takes its place: neither a `settings.xml`
`<server>` with the id nor an entry without an id whose `urls` take the
URL. raeva warns `ID_CREDENTIAL_WITHHELD`. A declaration in a
`settings.xml`, yours or one a project selects, does not bind the entry.
An id your `config.toml` does not declare follows the id to any
repository or mirror declared with it, including by a project you sync: a
repository in its `raeva.toml` or its POMs, or a repository or mirror in a
settings file its `.mvn/` selects with `-s` or a `-Duser.home` (a
`raeva.toml` cannot declare mirrors). So list `urls` on the entry, which
also keeps it to the paths you name on a shared host, or declare the
repository or mirror in `config.toml`.

A plain `http://` request that goes through a proxy of such a settings
file carries no `config.toml` entry, with or without an id or `urls`, and
nothing takes its place; raeva warns `ID_CREDENTIAL_WITHHELD`, naming the
proxy. Over `https://` that proxy sees only the `CONNECT`, and a proxy of
your own and a credential of the project's `raeva.toml` are unchanged.
Three narrow cases fall outside this rule. A `-s` you pass yourself whose
path holds `${user.home}` names a file the checkout chose when its
`.mvn/maven.config` or `.mvn/jvm.config` moves `user.home`, but raeva
takes the file for yours. A proxy in your own `settings.xml` with a
`${...}` that the checkout's `.mvn` files fill in still counts as yours.
On Windows, a checkout whose `raeva.toml` is a hard link to your
`config.toml` makes its entries count as the project's. Then neither this
rule nor the binding of an id to your `config.toml` origins above applies
to them. A symbolic link, and either kind of link on Linux and macOS, is
refused.

Review the repositories of a project you cloned before you sync it with
credentials. A pull request can change the project's POMs, so give a
job that syncs one no credentials, or a mirror with `<mirrorOf>*</mirrorOf>`
so that every repository goes through it. A settings file the project
selects (above) still moves a repository off that mirror: it replaces your
`settings.xml`, mirrors included, and a mirror it declares for one id alone
wins over a wildcard one, as in Maven, a `config.toml` mirror included.
A repository that a fetched POM (a remote parent, a
dependency or an imported BOM) declares with the id gets the entry only
when its origin (scheme, host and port) is one that a configured
repository, mirror or `transitive_repository_allowlist` entry, or a
repository of the project's own POMs, already uses. Elsewhere it is withheld
with `ID_CREDENTIAL_WITHHELD`; declare the repository in your configuration
if it should get the credential.

In the Maven 3.10 mode the username and password of a `settings.xml`
`<server>` go where Maven 3.10 sends them. Its
`maven.repository.credentialScope` (from `-D`, `.mvn/maven.config`,
`.mvn/jvm.config` or a `settings.xml` profile Maven's session reads) binds
the server's id to origins: those of the `settings.xml` mirrors with the
id, of the repositories and plugin repositories with the id of the profiles
`<activeProfiles>` names, of Maven Central for `central` unless their
repositories and their plugin repositories both have one with that id, and
of the server's `<repositoryOrigins>`. raeva also
binds the id to the `config.toml` repositories and mirrors with it, but not
to `raeva.toml`'s or the POMs'. With `origin`, the default, the credential
goes only to a bound origin when the id has one, and anywhere, as above,
when it has none; `strict` sends it only to a bound origin; `id` binds
nothing. Elsewhere it is withheld with `ID_CREDENTIAL_WITHHELD`. A
`<repositoryOrigin>` Maven refuses, another value of the property (exit 2
as a command-line `-D`), or, unless the scope is `id`, a mirror or
repository URL whose origin raeva cannot read as Maven does, such as a
non-ASCII host, is refused (exit 3). Maven also sends no username and password to a
repository a dependency's POM declares that no mirror replaces, unless
`aether.remoteRepositoryManager.authToDescriptorRepositories=true`, while
it collects the dependencies below that POM, but does when it fetches that
POM's own parent or imported BOMs through it, unless the repository came
in above that POM the same way. raeva does the same, and warns
`ID_CREDENTIAL_WITHHELD` where it withholds them. Mirror the repository or
set the property to send them. A bearer token from
`<httpHeaders>` and an `[[auth]]` entry are not bound, as Maven sends such
headers by id. The Maven 3.9 mode sends by id, as Maven 3.9 does. An
entry of your `config.toml` with an id and no `urls` stays with your
`config.toml`'s declarations of its id (above) in both modes.

An `[[auth]]` entry without an id is for repositories you would rather not
pair with ids one by one, such as the repositories of one registry. It
lists in `urls` the URLs it may be sent to. It goes to a repository or
mirror whose URL falls under one of them, and with each request to it,
redirect hops included, only while the request's URL does too and stays on
that origin; after a hop that leaves them it goes with no later one. A URL
falls under a listed one with the same scheme, host and port (a default
port is the same as its explicit form) and a path that is the listed path
or continues it at a `/`, so `https://repo.example/maven` takes
`https://repo.example/maven/x/` but not `https://repo.example/maven-x/` or
`https://repo.example.net/maven/`. Nothing else decides where it goes,
`settings.xml` included: a mirror gets it only when its own URL is listed.
An entry with neither an id nor `urls`, or with an empty `urls`, fails the
load (exit 3), as does a `urls` value that is not an http or https URL
with a host, or that holds `${`, an `@`, whitespace or a control
character, a query, a fragment, or a percent-encoded slash, backslash or
dot (`%2f`, `%5c`, `%2e`, also encoded again, as `%252f` or `%25%32f`, or,
at any level of decoding, a `%` that starts no encoding or bytes that are
not UTF-8). For the same reason a request URL whose path, as sent, has one
gets no entry that lists `urls`: a server that decodes it would read
another path than the one matched. An entry with an id may list `urls`
too, and is then sent only to a repository with that id under one of them,
by the same rules; elsewhere it is withheld with `ID_CREDENTIAL_WITHHELD`,
and no other entry goes in its place. Listing a URL does not vouch for a
repository there: one that only a fetched POM declares, which raeva
searches with `allow_transitive_repositories`, gets the entry only on an
origin that your configuration, `transitive_repository_allowlist` or the
project's own POMs name (above). An entry without an id is not held back
this way: it goes wherever its `urls` take the URL, whoever declared the
repository. An entry in the project's
`raeva.toml` is the project's own: it gives the project's credential to
the URLs it lists, and adds nothing to an entry in `config.toml`.

## Checking credentials

`raeva doctor` asks each configured repository, each repository the
project's POMs declare, and with `[plugins] lock = true` each plugin
repository of the POMs and of settings.xml, for a release POM raeva.lock
pins from it, else for the `org.apache:maven` metadata, with the
credentials `raeva sync` would send. It reports
connectivity, TLS and authentication failures, whether credentials were
sent, and whether the store is writable. A POM repository sync ignores, such
as plain HTTP to another host, is listed without a request, as is a
repository whose URL raeva cannot read, which sync skips as Maven does, with
a `warn`; a default that every module replaces under its id is not asked,
and a `file:` repository without its directory fails. A 401 or 403, here
and in a failed `raeva sync`, says when the Maven 3.10 credential scope
withheld a `settings.xml` username and password, and a row says when
your `config.toml` kept an entry with an id and no `urls` from the
repository's origin.

A check is `ok`, `fail`, `warn`, `info`, or `inconclusive`. A `warn` does
not change the exit status. Inconclusive is not a pass. A repository that answers 404 for the file `raeva doctor` asks for is
inconclusive, and some private repositories answer 404 to a wrong
credential too. Its row says whether credentials were sent. `raeva doctor`
exits 0 when no check fails, with a note that counts the inconclusive
checks, so check such a repository by fetching a file you know it holds,
such as one you published: a `raeva sync` that the store already answers
sends no request. Through a mirror of `central` or `*`, the row adds that a
private registry that does not proxy Maven Central belongs next to Central
as a repository, not as its mirror.
