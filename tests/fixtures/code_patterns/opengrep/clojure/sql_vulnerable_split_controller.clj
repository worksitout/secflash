;; Two-file sample for sf-clj-sql, first file: a handler hands a parameter to the store in
;; sql_vulnerable_split_service.clj, where the finding is expected.
(ns shop.web
  (:require [shop.store :as store]))

(defn cancel [req]
  (store/cancel-orders (get-in req [:params :customer])))
