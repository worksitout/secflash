;; Sample for sf-clj-path (Ring handlers): must be caught on the marked lines. A file name from
;; the request reads or sends any file the app can reach.
(ns files.handlers
  (:require [clojure.java.io :as io]
            [ring.util.response :as resp]))

(defn show [req]
  (slurp (str "docs/" (get-in req [:params :doc])))) ; expect: sf-clj-path

(defn download [{:keys [params]}]
  (resp/file-response (:file params) {:root "uploads"})) ; expect: sf-clj-path

(defn attachment [req]
  (io/input-stream (io/file "attachments" (-> req :params :name)))) ; expect: sf-clj-path
