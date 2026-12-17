import Foundation

struct Country: Decodable {
    let population: Int
    let languages: [String]
}

let path = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "data/countryinfo.json"
let data = try JSONDecoder().decode([String: Country].self, from: Data(contentsOf: URL(fileURLWithPath: path)))

let rows = data.sorted { $0.value.population > $1.value.population }
for (name, info) in rows {
    let padded = name.padding(toLength: 10, withPad: " ", startingAt: 0)
    print("\(padded) \(String(repeating: " ", count: 12 - String(info.population).count))\(info.population)  \(info.languages.joined(separator: ", "))")
}
let total = rows.reduce(0) { $0 + $1.value.population }
print("total      \(String(repeating: " ", count: 12 - String(total).count))\(total)")
