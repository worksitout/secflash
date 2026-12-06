;; Sample for sf-clj-sql (Ring handlers with clojure.java.jdbc and next.jdbc): must be caught on
;; the marked lines. Request parameters pasted into SQL text.
(ns shop.handlers
  (:require [clojure.java.jdbc :as jdbc]
            [next.jdbc.sql :as sql]))

(defn search [req]
  (let [q (get-in req [:params :q])]
    (jdbc/query db [(str "SELECT * FROM products WHERE name LIKE '%" q "%'")]))) ; expect: sf-clj-sql

(defn by-owner [{:keys [params]}]
  (sql/query ds [(format "SELECT * FROM orders WHERE owner = '%s'" (:owner params))])) ; expect: sf-clj-sql

(defn sort-by-column [request]
  (jdbc/execute! db [(str "SELECT * FROM products ORDER BY " (-> request :query-params :sort))])) ; expect: sf-clj-sql
