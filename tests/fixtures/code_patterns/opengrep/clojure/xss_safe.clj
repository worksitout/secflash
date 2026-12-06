;; Careful sample for sf-clj-xss: Hiccup 2 escapes text it is not told is raw, and raw is only
;; used on the app's own markup.
(ns pages.views
  (:require [hiccup2.core :as h]))

(defn profile [req]
  (str (h/html [:div.bio (get-in req [:params :bio])])))

(defn footer [_]
  (str (h/html [:footer (h/raw "&copy; Shop")])))
