/* Fake test site: a lazy chunk app.js imports but the home page never loads. Its private route
   is only reported if lazy chunk discovery fetches it. Used by tests/test_re_exposure.py. */
export const routes = [{ path: "/backoffice/refunds", page: "refunds" }];
