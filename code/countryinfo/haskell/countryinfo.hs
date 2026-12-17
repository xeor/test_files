-- Reads data/countryinfo.csv. runghc countryinfo.hs
import Data.List (intercalate, sortOn)
import Data.Ord (Down (..))
import System.Environment (getArgs)
import Text.Printf (printf)

splitOn :: Char -> String -> [String]
splitOn sep s = case break (== sep) s of
  (field, []) -> [field]
  (field, _ : rest) -> field : splitOn sep rest

main :: IO ()
main = do
  args <- getArgs
  let path = case args of
        (p : _) -> p
        [] -> "data/countryinfo.csv"
  content <- readFile path
  let rows =
        sortOn (\(_, population, _) -> Down population)
          [ (name, read population :: Integer, splitOn ';' languages)
          | line <- drop 1 (lines content)
          , let [name, population, _, languages] = splitOn ',' (filter (/= '\r') line)
          ]
  mapM_ (\(name, population, languages) -> printf "%-10s %12d  %s\n" name population (intercalate ", " languages)) rows
  printf "%-10s %12d\n" "total" (sum [population | (_, population, _) <- rows])
