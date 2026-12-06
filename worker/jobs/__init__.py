"""Maps each check kind (core.checks) to the function that runs it, plus the expiry look Gatus's
alerts queue, which belongs to no scan.

Uses: worker.jobs.* handlers. Used by: worker.main.
"""

from collections.abc import Callable

from worker.jobs.base import JobContext

Handler = Callable[[JobContext], None]


def handlers() -> dict[str, Handler]:
    # Imported lazily so a missing optional tool only breaks its own check.
    from worker.jobs.access.run import run_access_check
    from worker.jobs.api_test import run_api_test
    from worker.jobs.attack_surface import run_attack_surface
    from worker.jobs.build.run import run_build_check
    from worker.jobs.code_scan import run_code_scan
    from worker.jobs.dns_hygiene import run_dns_hygiene
    from worker.jobs.email_dns import run_email_dns
    from worker.jobs.js_checks import run_js_checks
    from worker.jobs.load_test import run_load_test
    from worker.jobs.lookalike import run_lookalike
    from worker.jobs.nuclei_release import KIND as NUCLEI_NEW_KIND
    from worker.jobs.nuclei_release import run_nuclei_new
    from worker.jobs.page_visit import run_page_visit
    from worker.jobs.re_exposure.probe import run_re_probe
    from worker.jobs.re_exposure.static import run_re_static
    from worker.jobs.security.admin_panels import run_admin_panels
    from worker.jobs.security.cors import run_cors
    from worker.jobs.security.exposed import run_exposed
    from worker.jobs.security.headers import run_headers
    from worker.jobs.security.kev_check import run_kev_check
    from worker.jobs.speed import run_speed
    from worker.jobs.tls import run_expiry_check, run_tls
    from worker.jobs.uptime import EXPIRY_KIND
    from worker.jobs.waf_present import run_waf_present
    from worker.jobs.zap import run_zap_baseline, run_zap_full

    return {
        "headers": run_headers,
        "tls": run_tls,
        "email_dns": run_email_dns,
        "speed": run_speed,
        "page_visit": run_page_visit,
        "js_checks": run_js_checks,
        "exposed": run_exposed,
        "code_scan": run_code_scan,
        "build_check": run_build_check,
        "zap_baseline": run_zap_baseline,
        "zap_full": run_zap_full,
        "load_test": run_load_test,
        "attack_surface": run_attack_surface,
        "lookalike": run_lookalike,
        "waf_present": run_waf_present,
        "api_test": run_api_test,
        "re_static": run_re_static,
        "re_probe": run_re_probe,
        "cors": run_cors,
        "dns_hygiene": run_dns_hygiene,
        "admin_panels": run_admin_panels,
        "access_check": run_access_check,
        EXPIRY_KIND: run_expiry_check,
        "kev_check": run_kev_check,
        NUCLEI_NEW_KIND: run_nuclei_new,
    }
