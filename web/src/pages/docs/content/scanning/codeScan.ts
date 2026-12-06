// Docs page "The code scan": what the scan reads in a repo, the languages and frameworks of the
// pattern checks, leaked keys, data paths, which files are scanned and what the repo uses. Facts
// follow worker/jobs/code_patterns (files.py, rating.py), core/codes/repo_*.py, KeyChecksCard and
// the Cloud page's repo sections.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const CODE_SCAN_PAGE: DocPage = {
  id: 'code-scan',
  label: 'The code scan',
  summary: 'What SecFlash reads in your repo, in which languages, and how its findings are rated.',
  keywords:
    'code scan repo packages keys secrets betterleaks leaked keys still works revoked not checked git history workflow gitlab azure pipelines tekton poutine pickle picklescan model joblib mcp tool description yara docker config patterns sql eval shell python javascript typescript vue svelte go ruby php elixir java kotlin c# csharp rust dart flutter scala lua openresty swift vapor hummingbird groovy grails jenkins jenkinsfile pipeline powershell pode solidity smart contract reentrancy vb.net visual basic f# fsharp giraffe clojure ring compojure apex salesforce crystal kemal lucky amber r shiny plumber heex eex phoenix templates objective-c ios android apk jadx supabase row-level security mobile expo flutter sbom cyclonedx data path flow evidence critical copied library jquery what your repos use',
  blocks: [
    {
      id: 'what-it-reads',
      title: 'What it reads',
      level: 2,
      body: [
        {
          p: 'The code scan reads the app’s [[repo]]. It never builds or runs the code. SecFlash stores file names and lines, never the code.',
        },
        {
          table: {
            head: ['Part', 'What it reports'],
            rows: [
              [
                'Packages',
                'Lockfile packages with a known hole. See [Dependency risk](/docs/dependency-risk).',
              ],
              [
                'Keys',
                'Keys anywhere in the [[git history]], one issue per key with every place it was committed. Critical in the newest commit, medium if only in old ones.',
              ],
              [
                'CI pipeline files',
                'Risky settings in GitHub, GitLab, Azure and Tekton pipelines.',
              ],
              [
                'Docker and config files',
                'Risky settings in Dockerfiles, compose files and other setup files.',
              ],
              ['Your own source', 'Risky patterns, in the languages below.'],
              [
                'JavaScript libraries copied into the repo',
                'A library file saved in the repo, such as an old jQuery, in a version with known holes (SF-SEC-780).',
              ],
              [
                'SQL files and routes',
                'Supabase tables without [[row-level security]] or with a policy open to everyone, a `service_role` key in browser code, paid routes with no login check, unsigned payment webhooks and login routes with no rate limit (SF-SEC-721 to 727), and database functions, views, grants and roles that get around row-level security (SF-SEC-750 to 756).',
              ],
              [
                'AI agent config files',
                'MCP server lists such as `.mcp.json`, and tool text that hides instructions or commands. See [Dependency risk](/docs/dependency-risk#agent-config).',
              ],
              ['AI model files', 'Files that run code when loaded.'],
              [
                'Mobile projects',
                'Expo, React Native, Flutter, Capacitor, Ionic and native iOS and Android projects: a secret built into the app, a token in plain storage, plain http, debug left on, web view risks (SF-SEC-728 to 734, 743 to 749, 785 to 792), and app store rules (SF-SEC-901 to 906, info only).',
              ],
            ],
          },
        },
        {
          p: 'Each scan also writes an [[SBOM]] (CycloneDX), downloadable from the app’s **Security** page and the report.',
        },
        {
          p: 'An uploaded Android build (`.apk`) is turned back into source with jadx, and the same code checks read that source.',
        },
      ],
    },
    {
      id: 'leaked-keys',
      title: 'Leaked keys',
      level: 2,
      paras: [
        'Betterleaks searches every commit for keys. To learn whether a found key still works, an admin ticks **Settings**, **Advanced**, **Leaked keys**. SecFlash then sends each found key to the service that issued it, and the issue’s evidence says **Still works**, **Revoked** or **Not checked**. A key that still works is critical.',
        'The switch is off as installed.',
      ],
    },
    {
      id: 'patterns',
      title: 'Risky patterns in your code',
      level: 2,
      body: [
        {
          p: 'The scan reads Python, JavaScript, TypeScript, Vue, Svelte, Go, Ruby, PHP, Elixir, Java, Kotlin, C#, Rust, C, C++, Perl, shell scripts, Dart, Scala, Lua, Swift, Groovy, PowerShell, VB.NET, F#, Clojure, Apex, Crystal, R and Solidity, plus Objective-C in an iOS app. It looks for SQL built from strings, `eval` and `exec`, shell commands built from input, weak hashing or encryption, certificate checks turned off, passwords in the code and unescaped HTML. Vue `v-html` and Svelte `{@html}` fed from a value count as unescaped HTML (SF-SEC-710).',
        },
        {
          p: 'For these frameworks the scan also follows data from the request to the place it is used (SQL, shell commands, outgoing requests, file paths, HTML and unsafe loaders):',
        },
        {
          table: {
            head: ['Language', 'Frameworks'],
            rows: [
              ['Python', 'Flask, Django, FastAPI'],
              ['JavaScript, TypeScript', 'Express, Fastify, Next.js, NestJS'],
              ['Ruby', 'Rails, Sinatra'],
              ['PHP', 'Plain PHP, Laravel, Symfony'],
              ['Elixir', 'Phoenix, Ecto, Plug'],
              ['Java, Kotlin', 'Servlets, Spring, JAX-RS, Ktor, Jenkins plugins'],
              ['C#', 'ASP.NET Core and classic ASP.NET'],
              ['Rust', 'axum, actix-web, Rocket'],
              ['Go', 'net/http, gin, Echo, Fiber, chi, gorilla/mux, httprouter, beego'],
              ['Dart', 'shelf, dart_frog, dart:io, and links into a Flutter app'],
              ['Scala', 'Play, Akka HTTP, Pekko HTTP, Scalatra'],
              ['Lua', 'OpenResty, Lapis, Kong and APISIX plugins, LuCI'],
              ['C, C++', 'CGI programs, FastCGI, cpp-httplib, Crow, Drogon, mongoose'],
              ['Perl', 'CGI.pm, Mojolicious, Dancer2, Catalyst, Plack'],
              ['Shell', 'CGI scripts'],
              ['Swift', 'Vapor, Hummingbird'],
              ['Groovy', 'Grails'],
              ['PowerShell', 'Azure Functions, Pode'],
              ['VB.NET', 'ASP.NET MVC and Web API, Web Forms'],
              ['F#', 'Giraffe, Falco, ASP.NET Core'],
              ['Clojure', 'Ring, Compojure, reitit'],
              ['Apex, LWC', 'Lightning, Visualforce, Apex REST'],
              ['Crystal', 'Kemal, Lucky, Amber'],
              ['R', 'Shiny, plumber'],
            ],
          },
        },
        {
          p: 'ERB, Haml, Slim, Blade, Twig, Razor, Blazor, Web Forms, Phoenix and Jenkins views are read for output that skips the template’s escaping.',
        },
        {
          p: 'Some languages have checks of their own: in C and C++, copies into a fixed-size buffer with no length limit, `gets` and format strings that are not fixed text; in shell and PowerShell, a script downloaded and run straight away and passwords written into commands; in Jenkins pipelines, build parameters pasted into shell steps.',
        },
        {
          p: 'In Solidity contracts the scan looks for money sent before the records are updated (SF-SEC-770), functions anyone can call that change the owner or pay out (SF-SEC-771), call results thrown away (SF-SEC-772) and sums that wrap around before Solidity 0.8 (SF-SEC-773). In Apex it looks for classes `without sharing` and records changed with no permission check (SF-SEC-774).',
        },
      ],
    },
    {
      id: 'data-paths',
      title: 'Data paths',
      level: 2,
      body: [
        {
          p: 'An issue found by following data shows its flow under **Evidence**: where the request data comes in, the lines it passes and where it ends up, each linked to the repo.',
        },
        {
          shot: {
            id: 'issue-evidence',
            alt: 'An issue page showing what was found and how to fix it, with the evidence the check recorded under it.',
          },
        },
        {
          p: 'A data path is critical when it carries request data into an SQL query, a shell command, code run from text or an unsafe loader, or a template, in your app’s production code. Other paths, and patterns without a flow, are medium at most. The app’s [Visuals](/docs/visuals) page draws every path.',
        },
      ],
    },
    {
      id: 'files-scanned',
      title: 'Which files are scanned',
      level: 2,
      paras: [
        'The scan reports on your own code. Dependencies, build output, tests and fixtures are left out by default. Change that under **App settings**, **Scanning**, **Repo scan scope**, or with a `.secflashignore` file. See [Scope](/docs/scope#repo-scope).',
      ],
    },
    {
      id: 'repo-uses',
      title: 'What your repo uses',
      level: 2,
      paras: [
        'Each code scan also lists the services the repo uses, on the **Cloud** page under **What the repos use**. It reads package manifests, Dockerfiles, compose files, GitHub workflows, Terraform files and sample env files such as `.env.example` (names only). A real `.env` is never opened.',
        '**Not found**, next to it, lists things a production app usually has that the scan did not find in the repo, such as error tracking, rate limiting or backups. They are suggestions with no severity and no alert, because they often live outside the repo.',
      ],
    },
  ],
}
