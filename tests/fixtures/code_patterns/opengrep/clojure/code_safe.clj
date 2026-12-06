;; Careful sample for sf-clj-code: clojure.edn reads data only, and the reader gets the app's own
;; text.
(ns calc.handlers
  (:require [clojure.edn :as edn]))

(defn settings [req]
  (edn/read-string (get-in req [:params :settings])))

(def defaults (read-string "{:theme :light}"))
