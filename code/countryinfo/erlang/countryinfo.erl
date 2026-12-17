%% OTP >= 27 (built-in json). escript countryinfo.erl [path]
-module(countryinfo).
-export([main/1]).

main(Args) ->
    Path = case Args of [P | _] -> P; [] -> "data/countryinfo.json" end,
    {ok, Raw} = file:read_file(Path),
    Data = json:decode(Raw),
    Rows = lists:sort(fun({_, A}, {_, B}) -> maps:get(<<"population">>, A) >= maps:get(<<"population">>, B) end,
                      maps:to_list(Data)),
    Total = lists:foldl(
        fun({Name, Info}, Sum) ->
            Population = maps:get(<<"population">>, Info),
            Languages = lists:join(<<", ">>, maps:get(<<"languages">>, Info)),
            io:format("~-10s ~12B  ~s~n", [Name, Population, Languages]),
            Sum + Population
        end, 0, Rows),
    io:format("~-10s ~12B~n", ["total", Total]).
