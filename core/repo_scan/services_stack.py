"""Repo scan catalogue data: hosting, database, login and payments. Our own list, written from
each service's own docs (the link in each entry). Adding a service is one entry.

Uses: core.repo_scan.signals. Used by: core.repo_scan.catalogue.
"""

from core.repo_scan.signals import Service, Signals

STACK: tuple[Service, ...] = (
    # --- Hosting ------------------------------------------------------------------------------
    Service(
        "vercel", "Vercel", "hosting", "https://vercel.com/docs/project-configuration",
        Signals(
            npm=("vercel", "@vercel/analytics", "@vercel/speed-insights"),
            files=("vercel.json",),
            env=("VERCEL_*",),
            actions=("amondnet/vercel-action",),
            terraform=("vercel",),
        ),
        integration="vercel",
    ),
    Service(
        "netlify", "Netlify", "hosting",
        "https://docs.netlify.com/configure-builds/file-based-configuration/",
        Signals(
            npm=("netlify-cli", "@netlify/functions"),
            files=("netlify.toml",),
            env=("NETLIFY_*",),
            actions=("nwtgck/actions-netlify",),
            terraform=("netlify",),
        ),
        integration="netlify",
    ),
    Service(
        "fly", "Fly.io", "hosting", "https://fly.io/docs/reference/configuration/",
        Signals(
            files=("fly.toml",),
            env=("FLY_API_TOKEN", "FLY_APP_NAME"),
            actions=("superfly/flyctl-actions",),
        ),
        integration="fly",
    ),
    Service(
        "render", "Render", "hosting", "https://render.com/docs/blueprint-spec",
        Signals(
            files=("render.yaml",),
            env=("RENDER_API_KEY", "RENDER_EXTERNAL_URL", "RENDER_DEPLOY_HOOK_URL"),
            terraform=("render",),
        ),
        integration="render",
    ),
    Service(
        "railway", "Railway", "hosting", "https://docs.railway.com/reference/config-as-code",
        Signals(
            npm=("@railway/cli",),
            files=("railway.json", "railway.toml"),
            env=("RAILWAY_*",),
        ),
        integration="railway",
    ),
    Service(
        "heroku", "Heroku", "hosting",
        "https://devcenter.heroku.com/articles/build-docker-images-heroku-yml",
        Signals(
            files=("heroku.yml",),
            env=("HEROKU_API_KEY", "HEROKU_APP_NAME"),
            actions=("akhileshns/heroku-deploy",),
            terraform=("heroku",),
        ),
    ),
    Service(
        "aws", "AWS", "hosting",
        "https://docs.aws.amazon.com/sdkref/latest/guide/environment-variables.html",
        Signals(
            npm=("@aws-sdk/*", "aws-sdk", "aws-cdk-lib"),
            pypi=("boto3", "aws-cdk-lib"),
            go=("github.com/aws/aws-sdk-go-v2", "github.com/aws/aws-sdk-go"),
            env=("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION", "AWS_DEFAULT_REGION"),
            actions=("aws-actions/*",),
            terraform=("aws",),
        ),
    ),
    Service(
        "gcp", "Google Cloud", "hosting",
        "https://cloud.google.com/docs/authentication/application-default-credentials",
        Signals(
            npm=("@google-cloud/*",),
            pypi=("google-cloud-*",),
            go=("cloud.google.com/go",),
            env=("GOOGLE_APPLICATION_CREDENTIALS", "GCP_PROJECT_ID", "GCLOUD_PROJECT"),
            actions=("google-github-actions/*",),
            terraform=("google",),
        ),
    ),
    Service(
        "azure", "Microsoft Azure", "hosting",
        "https://learn.microsoft.com/azure/developer/intro/azure-developer-overview",
        Signals(
            npm=("@azure/*",),
            pypi=("azure-*",),
            go=("github.com/azure/azure-sdk-for-go",),
            env=("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"),
            actions=("azure/*",),
            terraform=("azurerm",),
        ),
    ),
    Service(
        "hetzner", "Hetzner Cloud", "hosting", "https://docs.hetzner.cloud/",
        Signals(
            pypi=("hcloud",),
            go=("github.com/hetznercloud/hcloud-go",),
            env=("HCLOUD_TOKEN", "HETZNER_*"),
            actions=("hetznercloud/*",),
            terraform=("hcloud",),
        ),
        integration="hetzner",
    ),
    Service(
        "digitalocean", "DigitalOcean", "hosting", "https://docs.digitalocean.com/reference/api/",
        Signals(
            pypi=("pydo",),
            go=("github.com/digitalocean/godo",),
            files=(".do/app.yaml",),
            env=("DIGITALOCEAN_*",),
            actions=("digitalocean/*",),
            terraform=("digitalocean",),
            commands=("doctl",),
        ),
        integration="digitalocean",
    ),
    # --- Database -----------------------------------------------------------------------------
    Service(
        "supabase", "Supabase", "database", "https://supabase.com/docs/reference/cli/introduction",
        Signals(
            npm=("@supabase/*", "supabase"),
            pypi=("supabase",),
            go=("github.com/supabase-community/supabase-go",),
            files=("supabase/config.toml", "supabase/migrations/*"),
            env=("SUPABASE_*",),
            actions=("supabase/setup-cli",),
            terraform=("supabase",),
        ),
        integration="supabase",
    ),
    Service(
        "firebase", "Firebase", "database", "https://firebase.google.com/docs/cli",
        Signals(
            npm=("firebase", "firebase-admin", "firebase-tools"),
            pypi=("firebase-admin",),
            go=("firebase.google.com/go",),
            files=("firebase.json", ".firebaserc"),
            env=("FIREBASE_*",),
            actions=("firebaseextended/action-hosting-deploy",),
        ),
        integration="firebase",
    ),
    Service(
        "neon", "Neon", "database", "https://neon.tech/docs/serverless/serverless-driver",
        Signals(
            npm=("@neondatabase/*",),
            env=("NEON_*",),
            actions=("neondatabase/*",),
        ),
        integration="neon",
    ),
    Service(
        "planetscale", "PlanetScale", "database", "https://planetscale.com/docs",
        Signals(
            npm=("@planetscale/*",),
            env=("PLANETSCALE_*",),
            actions=("planetscale/*",),
            terraform=("planetscale",),
        ),
    ),
    Service(
        "mongodb", "MongoDB", "database", "https://www.mongodb.com/docs/drivers/",
        Signals(
            npm=("mongodb", "mongoose"),
            pypi=("pymongo", "motor"),
            go=("go.mongodb.org/mongo-driver",),
            env=("MONGODB_URI", "MONGODB_URL", "MONGO_URI", "MONGO_URL"),
            images=("mongo",),
            terraform=("mongodbatlas",),
        ),
    ),
    Service(
        "postgres", "PostgreSQL", "database", "https://www.postgresql.org/docs/current/",
        Signals(
            npm=("pg", "postgres"),
            pypi=("psycopg", "psycopg2", "psycopg2-binary", "asyncpg"),
            go=("github.com/jackc/pgx", "github.com/lib/pq"),
            images=("postgres", "postgis/postgis", "pgvector/pgvector"),
        ),
    ),
    Service(
        "mysql", "MySQL", "database", "https://dev.mysql.com/doc/",
        Signals(
            npm=("mysql", "mysql2"),
            pypi=("pymysql", "mysqlclient"),
            go=("github.com/go-sql-driver/mysql",),
            images=("mysql", "mariadb"),
        ),
    ),
    Service(
        "redis", "Redis", "database", "https://redis.io/docs/latest/develop/clients/",
        Signals(
            npm=("redis", "ioredis"),
            pypi=("redis",),
            go=("github.com/redis/go-redis", "github.com/go-redis/redis"),
            env=("REDIS_URL",),
            images=("redis", "valkey/valkey"),
        ),
    ),
    # --- Login --------------------------------------------------------------------------------
    Service(
        "auth0", "Auth0", "auth", "https://auth0.com/docs/libraries",
        Signals(
            npm=("auth0", "@auth0/*"),
            pypi=("auth0-python",),
            go=("github.com/auth0/go-auth0",),
            env=("AUTH0_*",),
            terraform=("auth0",),
        ),
    ),
    Service(
        "clerk", "Clerk", "auth", "https://clerk.com/docs",
        Signals(
            npm=("@clerk/*",),
            pypi=("clerk-backend-api",),
            go=("github.com/clerk/clerk-sdk-go",),
            env=("CLERK_*",),
        ),
    ),
    Service(
        "workos", "WorkOS", "auth", "https://workos.com/docs/sdks",
        Signals(
            npm=("@workos-inc/*",),
            pypi=("workos",),
            go=("github.com/workos/workos-go",),
            env=("WORKOS_*",),
        ),
    ),
    # --- Payments -----------------------------------------------------------------------------
    Service(
        "stripe", "Stripe", "payments", "https://docs.stripe.com/sdks",
        Signals(
            npm=("stripe", "@stripe/*"),
            pypi=("stripe",),
            go=("github.com/stripe/stripe-go",),
            env=("STRIPE_*",),
        ),
        integration="stripe",
    ),
    Service(
        "paddle", "Paddle", "payments", "https://developer.paddle.com/resources/overview",
        Signals(
            npm=("@paddle/*",),
            pypi=("paddle-python-sdk",),
            env=("PADDLE_*",),
        ),
    ),
    Service(
        "lemonsqueezy", "Lemon Squeezy", "payments", "https://docs.lemonsqueezy.com/api",
        Signals(
            npm=("@lemonsqueezy/*",),
            env=("LEMONSQUEEZY_*", "LEMON_SQUEEZY_*"),
        ),
    ),
    Service(
        "paypal", "PayPal", "payments", "https://developer.paypal.com/docs/api/overview/",
        Signals(
            npm=("@paypal/*",),
            env=("PAYPAL_*",),
        ),
    ),
)  # fmt: skip
