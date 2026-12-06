;; Sample for sf-clj-redirect (Compojure and Ring): must be caught on the marked lines. The
;; address to send the visitor to comes from the request.
(ns auth.routes
  (:require [compojure.core :refer [defroutes GET POST]]
            [ring.util.response :as resp]))

(defn after-login [req]
  (resp/redirect (get-in req [:params :next]))) ; expect: sf-clj-redirect

(defroutes routes
  (POST "/logout" [return-to]
    (resp/redirect return-to))) ; expect: sf-clj-redirect
