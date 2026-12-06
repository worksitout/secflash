"""Name tables for worker.jobs.code_reach: the module a Python package is imported as where it
differs from the name it is installed under, Python packages imported under their own name,
packages loaded by name at run time (never "not imported"), and the command an npm package adds.
Uses: nothing. Used by: worker.jobs.code_reach.
"""

# PyPI name (lower case, "-", "_" and "." as "_") to the modules it is imported as.
PY_IMPORT_NAMES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "beautifulsoup4": ("bs4",),
    "pillow": ("PIL",),
    "scikit_learn": ("sklearn",),
    "scikit_image": ("skimage",),
    "opencv_python": ("cv2",),
    "opencv_python_headless": ("cv2",),
    "opencv_contrib_python": ("cv2",),
    "python_dateutil": ("dateutil",),
    "python_dotenv": ("dotenv",),
    "python_jose": ("jose",),
    "python_multipart": ("multipart", "python_multipart"),
    "python_magic": ("magic",),
    "python_slugify": ("slugify",),
    "python_json_logger": ("pythonjsonlogger",),
    "python_docx": ("docx",),
    "python_pptx": ("pptx",),
    "python_telegram_bot": ("telegram",),
    "python_ldap": ("ldap",),
    "python_memcached": ("memcache",),
    "python_levenshtein": ("Levenshtein",),
    "pyjwt": ("jwt",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pyopenssl": ("OpenSSL",),
    "pynacl": ("nacl",),
    "pyserial": ("serial",),
    "pymupdf": ("fitz", "pymupdf"),
    "pyzmq": ("zmq",),
    "pypdf2": ("PyPDF2",),
    "pygithub": ("github",),
    "pysocks": ("socks",),
    "msgpack_python": ("msgpack",),
    "attrs": ("attr", "attrs"),
    "setuptools": ("setuptools", "pkg_resources"),
    "protobuf": ("google.protobuf",),
    "grpcio": ("grpc",),
    "grpcio_tools": ("grpc_tools",),
    "google_api_python_client": ("googleapiclient",),
    "google_auth": ("google.auth", "google.oauth2"),
    "google_cloud_storage": ("google.cloud.storage",),
    "google_cloud_bigquery": ("google.cloud.bigquery",),
    "google_cloud_pubsub": ("google.cloud.pubsub", "google.cloud.pubsub_v1"),
    "google_cloud_firestore": ("google.cloud.firestore",),
    "google_generativeai": ("google.generativeai",),
    "djangorestframework": ("rest_framework",),
    "djangorestframework_simplejwt": ("rest_framework_simplejwt",),
    "django_cors_headers": ("corsheaders",),
    "django_filter": ("django_filters",),
    "django_environ": ("environ",),
    "django_extensions": ("django_extensions",),
    "flask_sqlalchemy": ("flask_sqlalchemy",),
    "mysqlclient": ("MySQLdb",),
    "mysql_connector_python": ("mysql.connector",),
    "psycopg2_binary": ("psycopg2",),
    "psycopg_binary": ("psycopg",),
    "ruamel_yaml": ("ruamel.yaml",),
    "markupsafe": ("markupsafe",),
    "jinja2": ("jinja2",),
    "werkzeug": ("werkzeug",),
    "sentry_sdk": ("sentry_sdk",),
    "typing_extensions": ("typing_extensions",),
    "importlib_metadata": ("importlib_metadata",),
    "email_validator": ("email_validator",),
    "itsdangerous": ("itsdangerous",),
    "faiss_cpu": ("faiss",),
    "torch": ("torch",),
    "tensorflow_cpu": ("tensorflow",),
    "discord_py": ("discord",),
    "websocket_client": ("websocket",),
    "pywin32": ("win32api", "win32con", "win32com", "pywintypes"),
    "ipython": ("IPython",),
    "markdown": ("markdown",),
    "pyasn1_modules": ("pyasn1_modules",),
    "azure_storage_blob": ("azure.storage.blob",),
    "azure_identity": ("azure.identity",),
    "azure_core": ("azure.core",),
    "elastic_transport": ("elastic_transport",),
    "ldap3": ("ldap3",),
    "pymongo": ("pymongo", "bson", "gridfs"),
    "pytest_asyncio": ("pytest_asyncio",),
    "service_identity": ("service_identity",),
    "zope_interface": ("zope.interface",),
    "backports_zoneinfo": ("backports.zoneinfo",),
    "jose": ("jose",),
    "pdfminer_six": ("pdfminer",),
    "py": ("py",),
    "dnspython": ("dns",),
    "pyaml": ("pyaml",),
    "editdistance": ("editdistance",),
    "argon2_cffi": ("argon2",),
    "weasyprint": ("weasyprint",),
    "pytz": ("pytz",),
    "sqlalchemy": ("sqlalchemy",),
    "gitpython": ("git",),
}

# PyPI packages imported under their own name (in the normalised form above): for these, no
# import in the repo's Python files means "not imported". A package in neither table is
# "couldn't tell", since its module name isn't known without installing it.
PY_SAME_NAME = frozenset(
    """
    aiofiles aiohttp aiosignal alembic annotated_types anyio asgiref async_timeout authlib babel
    bcrypt bleach boto3 botocore cachetools certifi cffi chardet charset_normalizer click
    colorama configobj cryptography cssselect cython decorator defusedxml deprecated distro
    django docutils ecdsa exceptiongroup fastapi filelock flask frozenlist fsspec future gevent
    greenlet h11 h2 html5lib httpcore httplib2 httptools httpx idna iniconfig isodate jmespath
    joblib jsonpatch jsonpointer jsonschema keyring kombu langchain lxml mako marshmallow mistune
    more_itertools multidict networkx nltk numpy oauthlib openai openpyxl orjson packaging
    pandas paramiko pathspec pip platformdirs pluggy ply psutil pyarrow pyasn1 pycparser
    pydantic pydantic_core pydantic_settings pygments pyparsing pypdf pyramid pytest redis
    regex requests requests_oauthlib requests_toolbelt rich rsa s3transfer scipy scrapy
    simplejson six sniffio soupsieve sqlparse starlette tenacity toml tomli tornado tqdm
    transformers twisted tzdata ujson urllib3 uvloop virtualenv waitress websockets wheel
    wrapt xmltodict yarl zipp
    """.split()  # noqa: SIM905 (a word list reads better than 100 quoted strings)
)

# Loaded by name at run time or started from a command line, so no import shows it is used:
# database drivers named in a connection string, web servers, task runners. Always "couldn't
# tell" when no import is seen.
PY_BY_NAME = frozenset(
    """
    gunicorn uvicorn hypercorn daphne uwsgi waitress gevent eventlet uvloop httptools celery
    psycopg psycopg2 psycopg2_binary psycopg_binary asyncpg pymysql mysqlclient aiomysql
    mysql_connector_python aiosqlite pyodbc cx_oracle oracledb pymssql redis hiredis
    python_multipart email_validator setuptools pip wheel cryptography bcrypt argon2_cffi
    itsdangerous jinja2 lxml html5lib orjson ujson
    """.split()  # noqa: SIM905 (a word list reads better than 100 quoted strings)
)

NPM_BY_NAME = frozenset(
    """
    react-dom pg pg-native pg-hstore mysql mysql2 sqlite3 better-sqlite3 tedious oracledb
    mariadb mongodb sharp encoding bufferutil utf-8-validate pino-pretty source-map-support
    ts-node tsx server-only client-only reflect-metadata regenerator-runtime core-js tslib
    @swc/helpers @babel/runtime
    """.split()  # noqa: SIM905 (a word list reads better than 100 quoted strings)
)

# npm package to the command it adds, where the command isn't the package's own name: a script
# in package.json that runs the command uses the package.
NPM_COMMANDS: dict[str, tuple[str, ...]] = {
    "typescript": ("tsc", "tsserver"),
    "@angular/cli": ("ng",),
    "@vue/cli-service": ("vue-cli-service",),
    "@nestjs/cli": ("nest",),
    "@playwright/test": ("playwright",),
    "@biomejs/biome": ("biome",),
    "@tauri-apps/cli": ("tauri",),
    "@sveltejs/kit": ("svelte-kit",),
    "@remix-run/dev": ("remix",),
    "@capacitor/cli": ("cap",),
    "@changesets/cli": ("changeset",),
    "@commitlint/cli": ("commitlint",),
    "@storybook/cli": ("sb", "storybook"),
    "@swc/cli": ("swc",),
    "@babel/cli": ("babel",),
    "@expo/cli": ("expo",),
    "react-native": ("react-native",),
    "sass": ("sass",),
    "supabase": ("supabase",),
    "vercel": ("vercel", "vc"),
    "firebase-tools": ("firebase",),
    "netlify-cli": ("netlify", "ntl"),
    "wrangler": ("wrangler",),
    "drizzle-kit": ("drizzle-kit",),
    "node-gyp": ("node-gyp",),
    "npm-run-all": ("run-s", "run-p", "npm-run-all"),
    "npm-run-all2": ("run-s", "run-p", "npm-run-all"),
    "cross-env": ("cross-env", "cross-env-shell"),
    "@tailwindcss/cli": ("tailwindcss",),
    "webpack-cli": ("webpack",),
}
