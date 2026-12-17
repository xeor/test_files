// Reads data/countryinfo.csv. c++ -std=c++23 countryinfo.cpp
#include <algorithm>
#include <format>
#include <fstream>
#include <iostream>
#include <ranges>
#include <sstream>
#include <string>
#include <vector>

struct Country {
    std::string name;
    long long population;
    std::string languages;
};

int main(int argc, char** argv) {
    const std::string path = argc > 1 ? argv[1] : "data/countryinfo.csv";
    std::ifstream in(path);
    if (!in) {
        std::cerr << path << ": cannot open\n";
        return 1;
    }

    std::vector<Country> rows;
    std::string line;
    std::getline(in, line);  // header
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::stringstream ss(line);
        std::string name, population, data_age, languages;
        std::getline(ss, name, ',');
        std::getline(ss, population, ',');
        std::getline(ss, data_age, ',');
        std::getline(ss, languages, ',');
        std::ranges::replace(languages, ';', ',');
        std::string pretty;
        for (char ch : languages) pretty += ch == ',' ? std::string(", ") : std::string(1, ch);
        rows.push_back({name, std::stoll(population), pretty});
    }

    std::ranges::sort(rows, std::greater{}, &Country::population);
    long long total = 0;
    for (const auto& c : rows) {
        total += c.population;
        std::cout << std::format("{:<10} {:>12}  {}\n", c.name, c.population, c.languages);
    }
    std::cout << std::format("{:<10} {:>12}\n", "total", total);
}
