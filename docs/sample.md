# Offline builds on a sample of 30 projects

On 5 and 6 December 2026, raeva 0.7.0-rc.1 built 22 of 30 open-source
Maven projects offline from their lock, with the network denied: 17 from
the lock `raeva sync --build` wrote, and 5 more after one recorded build.
A development build of 0.7 had built 21 of the same 30 on 2 December; the
difference is one intermittent test, described below.

## The sample

The 30 projects were chosen by rules written down before raeva was run on
any of them:

- **Population:** the 500 most-starred Java repositories on GitHub that
  are not forks, are not archived, had a push in the year before the
  sample was drawn, and have a `pom.xml` at the root. None of the 48
  projects of [Verified against real projects](verification.md) is among
  them.
- **Groups:** each project goes to the first of five groups its POMs
  match: build extensions, annotation processors, many imported BOMs,
  several modules, a single module. Each group takes 6 projects, 3 with a
  Maven Wrapper and 3 without where it has enough of each.
- **Order:** within a group, projects are taken in the order of a salted
  hash of their GitHub name, fixed before the first pick.
- **Replacement:** a project is replaced by the next in that order when its
  commit cannot be fetched or plain Maven does not build it online. The
  command is `mvn -B -ntp test`, or `mvn -B -ntp -DskipTests package` when
  the tests fail online for another reason than a missing artifact: 16
  projects run `test` and 14 run `package`.

Each project's commit was pinned when it was picked. Its own Maven
Wrapper runs it where it has one, else Maven 3.9.16, on JDK 21 on macOS
arm64.

## What was measured

For each project, from an empty raeva home:

1. Online: `raeva sync --build test`, or `raeva sync -DskipTests --build
   package`.
2. In a fresh checkout of the same commit, with only `raeva.toml`,
   `raeva.lock`, raeva's store and the wrapper's Maven carried over:
   `raeva mvn -B -ntp test`, or `raeva mvn -B -ntp -DskipTests package`,
   inside a macOS sandbox profile that denies every outbound connection
   except to localhost.

A project passes when that build exits 0 with BUILD SUCCESS and, for a
`test` project, every test has the outcome it had in the online reference
runs of plain Maven. Where the build failed because a plugin downloads a file
while it runs, which no POM names, the decision to record was written
down from the log first; then `raeva sync --build <phase> --record` ran
once online and its lock was built offline the same way.

## Result

22 of 30 passed: 17 with the lock `raeva sync --build` wrote (S), 5 with a
recorded build (R).

| Project | Phase | Outcome |
| --- | --- | --- |
| openmrs/openmrs-core | package | refused: conflicting POMs |
| orientechnologies/orientdb | package | passed (R) |
| AsyncHttpClient/async-http-client | test | passed (S) |
| oinone/oinone-pamirs | package | passed (S) |
| zendesk/maxwell | package | passed (S) |
| devnied/EMV-NFC-Paycard-Enrollment | test | passed (S) |
| liyupi/yu-ai-code-mother | package | passed (S) |
| apache/fesod | package | refused: wrapper's Maven older than 3.9 |
| murraco/spring-boot-jwt | test | passed (S) |
| shijue-aid/aid-studio | package | passed (S) |
| justauth/JustAuth | test | passed (R) |
| tencentmusic/supersonic | package | passed (R) |
| spring-cloud/spring-cloud-config | package | passed (S) |
| spring-petclinic/spring-petclinic-microservices | test | passed (S) |
| spring-io/start.spring.io | package | failed: needs Node.js from the web |
| apache/incubator-seata-samples | test | passed (S) |
| yangzongzhuan/RuoYi-Vue | test | passed (S) |
| DerekYRC/mini-spring-cloud | package | passed (S) |
| cjbi/admin3 | package | refused: wrapper's Maven older than 3.9 |
| oracle/opengrok | package | failed: needs pip and PyPI |
| BiglySoftware/BiglyBT | test | refused: wrapper's Maven older than 3.9 |
| schemacrawler/SchemaCrawler | package | passed (R) |
| apache/rocketmq-spring | test | passed (R) |
| Sayi/poi-tl | test | failed: a test reads a web site |
| bit4woo/domain_hunter_pro | test | passed (S) |
| Smith-Cruise/Spring-Boot-Shiro | test | passed (S) |
| bit4woo/knife | test | passed (S) |
| pengrad/java-telegram-bot-api | test | passed (S) |
| niumoo/bing-wallpaper | test | passed (S) |
| Loophole-LLC/Bastillion | test | failed: needs Node.js from the web |

The five recorded builds pinned what a plugin fetched while it ran:
spotless's formatters for orientdb and supersonic, Surefire's JUnit 4
provider for JustAuth and rocketmq-spring, Byte Buddy's agent for
SchemaCrawler's `dependency:copy`, and a resource bundle for
rocketmq-spring.

## The eight that did not pass

- **apache/fesod:** its wrapper runs Maven 3.6.3, which raeva does not
  lock (`raeva sync` exit 3).
- **cjbi/admin3:** its wrapper runs Maven 3.8.6 (exit 3).
- **BiglySoftware/BiglyBT:** its wrapper runs Maven 3.8.6 (exit 3).
- **openmrs/openmrs-core:** two plugins read `org.slf4j:slf4j-parent:1.7.36`
  from two repositories that serve it with different bytes, so `raeva sync`
  refuses the project (exit 5).
- **spring-io/start.spring.io:** frontend-maven-plugin downloads Node.js
  and Yarn from the web during the build.
- **Loophole-LLC/Bastillion:** frontend-maven-plugin downloads Node.js and
  npm from the web during the build.
- **oracle/opengrok:** exec-maven-plugin runs pip, which reaches PyPI.
- **Sayi/poi-tl:** with a recorded build, Maven built it offline, but one
  test reads an image from a web site and errors without the network.

So: three use a Maven older than 3.9, four need the network for something
other than a Maven repository, and one has conflicting POMs.

On 2 December, async-http-client failed one test of 2,462 offline,
`LeastConnectionsSendTypeTest.concurrentRequestsSpreadTheirConnectionsAcrossTheAddresses`,
which also fails in 4 of 6 runs of plain `mvn -o` under the same sandbox.
On 0.7.0-rc.1, with a lock identical to that run's, every test passed. The
test is intermittent under the sandbox, so this project can go either way.
