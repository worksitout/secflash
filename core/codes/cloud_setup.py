"""SF-CLD codes for what the code scan reads in the repo about where the app runs: hosting config
files (800: vercel.json, netlify.toml, wrangler.toml, fly.toml, render.yaml) and containers (900:
the Dockerfile, the compose file and the base image's known holes), with our preset text. The
same text rewords Trivy's own Dockerfile rules that say the same thing (TRIVY_SAME), so one
problem reads one way whoever saw it. Like every SF-CLD code they are issues, not report rows.
Uses: core.codes.model. Used by: core.codes, worker.jobs.cloud_setup.
"""

from core.codes.model import Code, Preset, Snippet

HOSTING = "code.hosting."
CONTAINER = "code.container."
COMPOSE = "code.compose."
IMAGE = "code.image."

DOCKER_BEST = (
    "Docker: building best practices",
    "https://docs.docker.com/build/building/best-practices/",
)
DOCKER_SECRETS = ("Docker: build secrets", "https://docs.docker.com/build/building/secrets/")
COMPOSE_REF = (
    "Docker: Compose file reference",
    "https://docs.docker.com/reference/compose-file/services/",
)
DOCKER_UFW = (
    "Docker: packet filtering and firewalls",
    "https://docs.docker.com/engine/network/packet-filtering-firewalls/",
)
DOCKER_SOCKET = (
    "Docker: protect the Docker daemon socket",
    "https://docs.docker.com/engine/security/protect-access/",
)
MDN_CORS = (
    "MDN: Access-Control-Allow-Origin",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin",
)
OWASP_SECRETS = (
    "OWASP: Secrets Management Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
)
FLY_REF = ("Fly.io: app configuration", "https://fly.io/docs/reference/configuration/")
VERCEL_CRON = (
    "Vercel: securing cron jobs",
    "https://vercel.com/docs/cron-jobs/manage-cron-jobs#securing-cron-jobs",
)
RENDER_REF = ("Render: Blueprint spec", "https://render.com/docs/blueprint-spec")
_RESCAN = "Push the change: the next code scan closes this issue."

CLOUD_SETUP: tuple[Code, ...] = (
    # 800 Setup files
    Code(
        "SF-CLD-801",
        "Hosting config lets any site read responses",
        (f"{HOSTING}cors_wildcard",),
        preset=Preset(
            why="The file sends Access-Control-Allow-Origin: * for these paths. A script on any "
            "website can then read what they answer, which is fine for public data and wrong "
            "for anything that depends on who is asking.",
            steps=(
                "Open the file on the lines in the evidence.",
                "Name the sites that may read the answer instead of *, or drop the header where "
                "no other site needs it.",
                _RESCAN,
            ),
            false_alarm="Public files and public APIs (fonts, open data) are meant to be read "
            "from anywhere.",
            refs=(MDN_CORS,),
        ),
        owasp=("A02",),
        cwe=(942,),
    ),
    Code(
        "SF-CLD-802",
        "Key written into a hosting config file",
        (f"{HOSTING}secret",),
        attack=("T1552.001",),
        preset=Preset(
            why="A key or password is written into the hosting config as plain text. Everyone "
            "who can read the repo, now or in its history, has it.",
            steps=(
                "Revoke the key at the service that issued it and create a new one.",
                "Store the new one as a secret at the host (its dashboard or CLI) and keep only "
                "the name in the file.",
            ),
            false_alarm="A value that is public by design, such as a site key for the browser, "
            "can stay in the file.",
            refs=(OWASP_SECRETS,),
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-CLD-803",
        "Fly app answers plain http",
        (f"{HOSTING}fly_no_https",),
        preset=Preset(
            why="The service in fly.toml doesn't set force_https. Fly then serves the app over "
            "plain http as well, and a visitor who lands there sends cookies and forms "
            "unencrypted.",
            steps=(
                "Set force_https = true under [http_service].",
                "Deploy, then open the http:// address: it should jump to https://.",
            ),
            snippet=Snippet("fly.toml", "[http_service]\n  force_https = true"),
            false_alarm="An app that redirects to https itself is covered already.",
            refs=(FLY_REF,),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-CLD-804",
        "Render database accepts connections from any address",
        (f"{HOSTING}render_db_open",),
        preset=Preset(
            why="The database in render.yaml takes connections from the whole internet. Its "
            "password is the only thing between it and anyone who tries.",
            steps=(
                "Set ipAllowList: [] to allow only your own Render services.",
                "Or list the few addresses that need to reach it from outside.",
            ),
            snippet=Snippet("render.yaml", "databases:\n  - name: db\n    ipAllowList: []"),
            false_alarm="A database that tools outside Render must reach from changing addresses "
            "needs the open list; give it a long password.",
            refs=(RENDER_REF,),
        ),
        owasp=("A02",),
        cwe=(284,),
    ),
    Code(
        "SF-CLD-805",
        "Scheduled route anyone can call",
        (f"{HOSTING}cron_open",),
        preset=Preset(
            why="The address of a scheduled job is public. Without a secret check in the route, "
            "anyone who knows the address can start the job whenever they like.",
            steps=(
                "Set a CRON_SECRET variable in the project's settings at Vercel. Vercel then "
                "sends it with every scheduled call as Authorization: Bearer <CRON_SECRET>.",
                "In the route, compare the Authorization header with that value and answer 401 "
                "when it doesn't match.",
                _RESCAN,
            ),
            snippet=Snippet(
                "app/api/cron/route.ts",
                "export function GET(req: Request) {\n"
                "  const sent = req.headers.get('authorization')\n"
                "  if (sent !== `Bearer ${process.env.CRON_SECRET}`) {\n"
                "    return new Response('Unauthorized', { status: 401 })\n"
                "  }\n"
                "  // the job\n"
                "}",
            ),
            false_alarm="A route that checks its caller in a way we couldn't read, or one that is "
            "harmless to run at any time, can stay as it is.",
            refs=(VERCEL_CRON,),
        ),
        owasp=("A01",),
        cwe=(306,),
    ),
    # 900 Containers
    Code(
        "SF-CLD-901",
        "Base image has no fixed version",
        (f"{CONTAINER}base_unpinned",),
        preset=Preset(
            why="FROM names an image with no tag, or with latest. Every build takes whatever "
            "that points to on the day, so the same Dockerfile gives different containers and "
            "an update can change the app without a commit.",
            steps=(
                "Name a version in FROM, such as node:22.11-bookworm-slim.",
                "Raise it on purpose when you update.",
            ),
            snippet=Snippet("Dockerfile", "FROM node:22.11-bookworm-slim"),
            false_alarm="A throwaway image for a demo or a test can follow latest.",
            refs=(DOCKER_BEST,),
        ),
        owasp=("A03",),
        cwe=(1104,),
    ),
    Code(
        "SF-CLD-902",
        "Container runs as root",
        (f"{CONTAINER}root",),
        preset=Preset(
            why="The Dockerfile never switches away from root. The app then runs with full "
            "rights inside the container, and a hole in the app gives an attacker root there, "
            "which makes getting out of the container much easier.",
            steps=(
                "Create a user in the Dockerfile and switch to it with USER before CMD.",
                "Give that user the folders the app writes to.",
            ),
            snippet=Snippet(
                "Dockerfile",
                "RUN useradd --system --uid 10001 app\nUSER app",
            ),
            false_alarm="Some base images already switch to another user (distroless nonroot, "
            "Chainguard). A Dockerfile can't show that.",
            refs=(DOCKER_BEST,),
        ),
        owasp=("A02",),
        cwe=(250,),
    ),
    Code(
        "SF-CLD-903",
        "Key written into a Dockerfile",
        (f"{CONTAINER}secret",),
        attack=("T1552.001",),
        preset=Preset(
            why="A key or password is set with ENV or ARG. It stays readable in the image's "
            "layers and history for everyone who can pull the image, and in the repo.",
            steps=(
                "Revoke the key at the service that issued it and create a new one.",
                "Pass it when the container starts (an environment variable from your host's "
                "secrets), or with a build secret if the build needs it.",
            ),
            snippet=Snippet(
                "Dockerfile",
                "RUN --mount=type=secret,id=npm_token \\\n"
                '    NPM_TOKEN="$(cat /run/secrets/npm_token)" npm ci',
            ),
            false_alarm="A default that only works on a developer's machine, like a local test "
            "password, gives nothing away.",
            refs=(DOCKER_SECRETS,),
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-CLD-904",
        "Dockerfile downloads a file with ADD",
        (f"{CONTAINER}add_url",),
        preset=Preset(
            why="ADD fetches the address on every build and puts in the image whatever comes "
            "back, unchecked. If that file is swapped at the source, the swap ends up in your "
            "container.",
            steps=(
                "Add --checksum=sha256:... to the ADD line, so a changed file fails the build.",
                "Or download it in a RUN step that checks its checksum.",
            ),
            snippet=Snippet(
                "Dockerfile",
                "ADD --checksum=sha256:<hash> https://example.com/tool.tar.gz /tmp/",
            ),
            false_alarm="A file from your own server that you mean to change between builds "
            "can't have a fixed checksum.",
            refs=(DOCKER_BEST,),
        ),
        owasp=("A08",),
        cwe=(494,),
    ),
    Code(
        "SF-CLD-905",
        "Container has no health check",
        (f"{CONTAINER}no_healthcheck",),
        preset=Preset(
            why="The Dockerfile has no HEALTHCHECK. Docker then only knows whether the process "
            "is alive, not whether the app still answers, so a hung app keeps getting traffic "
            "and is never restarted.",
            steps=(
                "Add a HEALTHCHECK that asks the app's own health address.",
                "Keep that address cheap: no database query on every call.",
            ),
            snippet=Snippet(
                "Dockerfile",
                "HEALTHCHECK --interval=30s --timeout=3s \\\n"
                "  CMD wget -qO- http://127.0.0.1:8000/health || exit 1",
            ),
            false_alarm="A host that runs its own health checks (Fly, Render, Kubernetes, a "
            "healthcheck in the compose file) doesn't need this one.",
            refs=(DOCKER_BEST,),
        ),
    ),
    Code(
        "SF-CLD-906",
        "Compose service runs privileged",
        (f"{COMPOSE}privileged",),
        preset=Preset(
            why="The service has privileged: true, which gives its container almost every right "
            "the host has. Whoever gets into that container owns the server.",
            steps=(
                "Remove privileged: true.",
                "If the service needs one specific right, give only that one with cap_add.",
            ),
            false_alarm="A few tools that manage the host itself (a VPN, a container runtime "
            "inside a container) can't run without it.",
            refs=(COMPOSE_REF,),
        ),
        owasp=("A02",),
        cwe=(250,),
    ),
    Code(
        "SF-CLD-907",
        "Compose service mounts the Docker socket",
        (f"{COMPOSE}docker_socket",),
        preset=Preset(
            why="The service mounts /var/run/docker.sock. A container that can reach it can "
            "start any other container, also one that mounts the whole disk, so it is the same "
            "as root on the server. Read-only doesn't help.",
            steps=(
                "Remove the mount if the service works without it.",
                "If it must talk to Docker, put a socket proxy in between that allows only the "
                "calls it needs.",
            ),
            false_alarm="Tools whose whole job is managing containers (Traefik, Watchtower, "
            "Portainer) need it. Keep them off the public internet.",
            refs=(DOCKER_SOCKET, COMPOSE_REF),
        ),
        owasp=("A02",),
        cwe=(250,),
    ),
    Code(
        "SF-CLD-908",
        "Compose publishes a database port to every address",
        (f"{COMPOSE}db_port",),
        preset=Preset(
            why="The database's port is published with no address in front. Docker then opens "
            "it on every network interface, past ufw, so on a server with a public address the "
            "database can be reached from the internet.",
            steps=(
                "Drop the ports: entry if only other containers use the database: they reach it "
                "by service name.",
                "Or bind it to the machine itself: 127.0.0.1:5432:5432.",
            ),
            snippet=Snippet("compose", 'ports:\n  - "127.0.0.1:5432:5432"'),
            false_alarm="A compose file used only on a laptop is behind the home router.",
            refs=(DOCKER_UFW, COMPOSE_REF),
        ),
        owasp=("A02",),
        cwe=(668,),
    ),
    Code(
        "SF-CLD-909",
        "Compose service has no memory limit",
        (f"{COMPOSE}no_memory_limit",),
        preset=Preset(
            why="The service has no memory limit. One service with a leak or under attack can "
            "then take all the server's memory, and Linux kills whatever it picks, often the "
            "database.",
            steps=(
                "Set mem_limit, or deploy.resources.limits.memory, on each service.",
                "Start with twice what the service uses on a normal day.",
            ),
            snippet=Snippet("compose", "services:\n  api:\n    mem_limit: 512m"),
            false_alarm="On a server that runs one service only, the server's own memory is "
            "the limit.",
            refs=(COMPOSE_REF,),
        ),
    ),
    Code(
        "SF-CLD-910",
        "Compose image has no fixed version",
        (f"{COMPOSE}image_unpinned",),
        preset=Preset(
            why="The image has no tag, or latest. The next pull takes whatever that points to "
            "that day, so a restart can bring a new major version of your database.",
            steps=(
                "Name a version: postgres:16.4, not postgres or postgres:latest.",
                "Raise it on purpose when you update, after reading the release notes.",
            ),
            false_alarm="A tool you want to follow its newest release, on a machine where a "
            "break costs nothing, can stay on latest.",
            refs=(COMPOSE_REF,),
        ),
        owasp=("A03",),
        cwe=(1104,),
    ),
    Code(
        "SF-CLD-911",
        "Base image has packages with known holes",
        (f"{IMAGE}holes",),
        attack=("T1190",),
        preset=Preset(
            why="The image your Dockerfile builds on ships packages with published security "
            "holes that already have a fix. They are operating system packages, or libraries "
            "baked into the image (Node, Python, Go, Ruby, Java). Your container inherits "
            "every one of them.",
            steps=(
                "Move FROM to a newer tag of the same image and rebuild.",
                "If the newest tag still has them, add a line that updates the packages named "
                "in the evidence, or switch to a slimmer image with fewer packages.",
                "Rebuild on a schedule, so fixes in the base image reach you.",
            ),
            false_alarm="A hole in a package your app never calls may not be reachable. It is "
            "still cheaper to update than to prove.",
            refs=(DOCKER_BEST,),
        ),
        owasp=("A03",),
        cwe=(1395,),
    ),
)

# Trivy's Dockerfile rules (by number: "DS-0002" and the older "DS002" are both 2) that say what
# one of our own checks says. Its finding keeps its check_id and code and takes our words; ours
# for the same file is then left out.
TRIVY_SAME: dict[int, str] = {
    1: f"{CONTAINER}base_unpinned",
    2: f"{CONTAINER}root",
    26: f"{CONTAINER}no_healthcheck",
}
