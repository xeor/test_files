namespace py countryinfo

struct Country {
  1: required string name
  2: required i64 population
  3: required string data_age
  4: required list<string> languages
}

struct CountryList {
  1: required list<Country> countries
}
