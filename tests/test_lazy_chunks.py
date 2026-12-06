"""Tests for lazy chunk discovery: webpack's chunk-URL function, Vite/Next hashed paths in strings,
where each path resolves to, and that plain file names aren't mistaken for chunks. The samples are
trimmed from real webpack 5 and Vite 5 production builds.

Uses: worker.jobs.lazy_chunks. Used by: pytest.
"""

from worker.jobs.lazy_chunks import references, string_chunks, webpack_chunks

# webpack 5 --mode production, arrow-function runtime
WEBPACK = (
    "o.f={},o.e=e=>Promise.all(Object.keys(o.f).reduce((t,r)=>(o.f[r](e,t),t),[])),o.u=e=>"
    '"static/js/"+e+"."+{227:"48b3bb9f",447:"a50d5d56"}[e]+".chunk.js",o.g=function(){}'
)
# Next.js-style runtime: function form, a name map and a hash map
NEXT = (
    'o.u=function(e){return"static/chunks/"+({123:"pages/admin"}[e]||e)+"."+'
    '{123:"abc12345",456:"def67890"}[e]+".js"},o.miniCssF=function(e){}'
)
# Vite 5: the entry's dynamic imports, wrapped in the preload helper
VITE = (
    'm={"/":()=>f(()=>import("./home-DSf57Jsf.js"),[]),'
    '"/settings":()=>f(()=>import("./settings-Bqjk05Cq.js"),[])};export{f as _};'
)


def test_webpack_chunk_function() -> None:
    assert webpack_chunks(WEBPACK) == [
        "static/js/227.48b3bb9f.chunk.js",
        "static/js/447.a50d5d56.chunk.js",
    ]
    assert references("https://shop.test/_next/static/chunks/webpack-1.js", NEXT) == [
        "https://shop.test/_next/static/chunks/pages/admin.abc12345.js",
        "https://shop.test/_next/static/chunks/456.def67890.js",
    ]


def test_vite_imports_resolve_next_to_the_importer() -> None:
    assert references("https://shop.test/assets/index-D2BzbFjo.js", VITE) == [
        "https://shop.test/assets/home-DSf57Jsf.js",
        "https://shop.test/assets/settings-Bqjk05Cq.js",
    ]


def test_public_path_comes_from_the_script_url() -> None:
    manifest = 'self.__BUILD_MANIFEST={"/admin":["static/chunks/pages/admin-5f3a2b1c9d.js"]}'
    assert references("https://shop.test/_next/static/b1/_buildManifest.js", manifest) == [
        "https://shop.test/_next/static/chunks/pages/admin-5f3a2b1c9d.js"
    ]
    assert references("https://shop.test/static/js/main.1.js", WEBPACK)[0] == (
        "https://shop.test/static/js/227.48b3bb9f.chunk.js"
    )


def test_unhashed_names_are_not_chunks() -> None:
    js = 'a="react.js";b="jquery.min.js";c="webpack-runtime.js";d="lodash-es.js";e="https://x/a1b2c3d4.js"'
    assert string_chunks(js) == []
