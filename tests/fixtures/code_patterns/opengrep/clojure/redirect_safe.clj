;; Careful sample for sf-clj-redirect: fixed addresses on this site.
(ns auth.routes
  (:require [compojure.core :refer [defroutes POST]]
            [ring.util.response :as resp]))

(defn after-login [req]
  (resp/redirect "/account"))

(defroutes routes
  (POST "/logout" [return-to]
    (resp/redirect "/")))
