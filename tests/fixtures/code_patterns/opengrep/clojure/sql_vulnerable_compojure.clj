;; Sample for sf-clj-sql (Compojure routes with next.jdbc): must be caught on the marked lines. A
;; route's path value pasted into SQL text.
(ns shop.routes
  (:require [compojure.core :refer [defroutes GET DELETE]]
            [next.jdbc :as jdbc]))

(defroutes app-routes
  (GET "/tag/:tag" [tag]
    (jdbc/execute! ds [(str "SELECT * FROM products WHERE tag = '" tag "'")])) ; expect: sf-clj-sql
  (DELETE "/user/:name" [name]
    (jdbc/execute-one! ds [(str "DELETE FROM users WHERE name = '" name "'")]))) ; expect: sf-clj-sql
