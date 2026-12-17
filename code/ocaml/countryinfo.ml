(* Reads data/countryinfo.csv. ocaml countryinfo.ml *)
let () =
  let path = if Array.length Sys.argv > 1 then Sys.argv.(1) else "data/countryinfo.csv" in
  let lines = In_channel.with_open_text path In_channel.input_all |> String.split_on_char '\n' in
  let rows =
    lines
    |> List.tl
    |> List.filter_map (fun line ->
           match String.split_on_char ',' (String.trim line) with
           | [ name; population; _; languages ] ->
               Some (name, int_of_string population, String.split_on_char ';' languages)
           | _ -> None)
    |> List.sort (fun (_, a, _) (_, b, _) -> compare b a)
  in
  List.iter
    (fun (name, population, languages) ->
      Printf.printf "%-10s %12d  %s\n" name population (String.concat ", " languages))
    rows;
  Printf.printf "%-10s %12d\n" "total" (List.fold_left (fun sum (_, p, _) -> sum + p) 0 rows)
