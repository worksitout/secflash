;; Two-file sample for sf-clj-sql, second file: the customer from the handler in
;; sql_vulnerable_split_controller.clj is pasted into SQL text here.
(ns shop.store
  (:require [clojure.java.jdbc :as jdbc]))

(defn cancel-orders [customer]
  (jdbc/execute! db [(str "UPDATE orders SET state = 'x' WHERE customer = '" customer "'")])) ; expect: sf-clj-sql
