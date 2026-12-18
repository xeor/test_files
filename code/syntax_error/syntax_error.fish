function greet
    if test -n "$argv[1]"
        echo "Hello, $argv[1]"
end

greet world
