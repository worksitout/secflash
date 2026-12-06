;; Careful sample for sf-clj-shell: a fixed program gets the value as one argument, with no
;; shell in between.
(ns tools.handlers
  (:require [clojure.java.shell :as shell]))

(defn ping [req]
  (let [host (get-in req [:params :host])]
    (shell/sh "ping" "-c" "1" host)))

(defn uptime [req]
  (shell/sh "sh" "-c" "uptime"))
