#include <iostream>
#include <string>

struct Greeter {
    void greet(const std::string &name) { std::cout << "Hello, " << name << '\n'; }
}

int main() {
    Greeter{}.greet("world");
}
