# Elixir >= 1.18 (built-in JSON)
path = List.first(System.argv(), "data/countryinfo.json")
data = path |> File.read!() |> JSON.decode!()

rows = Enum.sort_by(data, fn {_, info} -> info["population"] end, :desc)

for {name, info} <- rows do
  IO.puts(
    String.pad_trailing(name, 10) <>
      " " <> String.pad_leading(Integer.to_string(info["population"]), 12) <>
      "  " <> Enum.join(info["languages"], ", ")
  )
end

total = rows |> Enum.map(fn {_, info} -> info["population"] end) |> Enum.sum()
IO.puts(String.pad_trailing("total", 10) <> " " <> String.pad_leading(Integer.to_string(total), 12))
