;; Sample for sf-clj-xss (Hiccup 2 pages): must be caught on the marked lines. A parameter marked
;; as raw HTML, which Hiccup then sends unescaped.
(ns pages.views
  (:require [hiccup2.core :as h]
            [hiccup.util :as util]))

(defn profile [req]
  (str (h/html [:div.bio (h/raw (get-in req [:params :bio]))]))) ; expect: sf-clj-xss

(defn notice [{:keys [query-params]}]
  (str (h/html [:p (util/raw-string (get query-params "msg"))]))) ; expect: sf-clj-xss
