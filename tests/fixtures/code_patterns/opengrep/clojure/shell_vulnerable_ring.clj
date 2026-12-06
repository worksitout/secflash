;; Sample for sf-clj-shell (Ring handlers): must be caught on the marked lines. A parameter run as
;; a program, put into a shell's command text, or handed to Runtime.exec.
(ns tools.handlers
  (:require [clojure.java.shell :as shell]))

(defn ping [req]
  (let [host (get-in req [:params :host])]
    (shell/sh "sh" "-c" (str "ping -c 1 " host)))) ; expect: sf-clj-shell

(defn run-tool [{:keys [params]}]
  (shell/sh (:tool params) "--version")) ; expect: sf-clj-shell

(defn lookup [req]
  (.exec (Runtime/getRuntime) (str "nslookup " (-> req :params :name)))) ; expect: sf-clj-shell
