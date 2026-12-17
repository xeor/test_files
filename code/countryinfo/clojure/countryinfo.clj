;; Reads data/countryinfo.csv. clojure -M countryinfo.clj
(require '[clojure.string :as str])

(let [path (or (first *command-line-args*) "data/countryinfo.csv")
      rows (->> (str/split-lines (slurp path))
                rest
                (map #(str/split (str/trim %) #","))
                (map (fn [[name population _ languages]]
                       {:name name
                        :population (parse-long population)
                        :languages (str/replace languages ";" ", ")}))
                (sort-by :population >))]
  (doseq [{:keys [name population languages]} rows]
    (println (format "%-10s %12d  %s" name population languages)))
  (println (format "%-10s %12d" "total" (reduce + (map :population rows)))))
