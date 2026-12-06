;; Careful sample for sf-clj-sql: values go in after the SQL text as parameters, and an id is
;; read out as a number first.
(ns shop.handlers
  (:require [clojure.java.jdbc :as jdbc]
            [next.jdbc :as njdbc]
            [compojure.core :refer [defroutes GET]]))

(defn search [req]
  (let [q (get-in req [:params :q])]
    (jdbc/query db ["SELECT * FROM products WHERE name LIKE ?" (str "%" q "%")])))

(defn product [req]
  (let [id (parse-long (get-in req [:params :id]))]
    (jdbc/query db [(str "SELECT * FROM products WHERE id = " id)])))

(defroutes app-routes
  (GET "/tag/:tag" [tag]
    (njdbc/execute! ds ["SELECT * FROM products WHERE tag = ?" tag])))
