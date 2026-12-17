# Reads data/countryinfo.csv. Rscript countryinfo.R
args <- commandArgs(trailingOnly = TRUE)
path <- if (length(args) > 0) args[1] else "data/countryinfo.csv"

data <- read.csv(path, stringsAsFactors = FALSE)
data <- data[order(-data$population), ]

for (i in seq_len(nrow(data))) {
  cat(sprintf("%-10s %12.0f  %s\n", data$country[i], data$population[i], gsub(";", ", ", data$languages[i])))
}
cat(sprintf("%-10s %12.0f\n", "total", sum(data$population)))
