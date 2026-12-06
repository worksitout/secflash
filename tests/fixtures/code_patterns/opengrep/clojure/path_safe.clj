;; Careful sample for sf-clj-path: only the file's own name is kept, or the path is fixed.
(ns files.handlers
  (:require [clojure.java.io :as io]))

(defn show [req]
  (let [name (.getName (io/file (get-in req [:params :doc])))]
    (slurp (str "docs/" name))))

(defn readme [_]
  (slurp "docs/readme.txt"))

(defn upload-json [req]
  (let [text (slurp (:body req))]
    {:status 200 :body (count text)}))

(defn feed [{:keys [body]}]
  (with-open [in (io/reader (java.util.zip.GZIPInputStream. body))]
    (count (line-seq in))))
