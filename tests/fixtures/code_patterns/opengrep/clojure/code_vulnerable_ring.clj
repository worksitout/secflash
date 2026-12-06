;; Sample for sf-clj-code (Ring handlers): must be caught on the marked lines. A parameter read
;; with the Clojure reader, which runs #=(...) forms, or evaluated.
(ns calc.handlers)

(defn settings [req]
  (read-string (get-in req [:params :settings]))) ; expect: sf-clj-code

(defn calculate [{:keys [body-params]}]
  (eval (read-string (:expr body-params)))) ; expect: sf-clj-code

(defn script [req]
  (load-string (-> req :form-params :script))) ; expect: sf-clj-code
