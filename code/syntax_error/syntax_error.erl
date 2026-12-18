-module(syntax_error).
-export([greet/1, main/0]).

greet(Name) ->
    io:format("Hello, ~s~n", [Name]),

main() ->
    greet("world").
