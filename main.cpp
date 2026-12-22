#include <iostream>
#include <string_view>

#ifndef UNISON_VERSION
#define UNISON_VERSION "0.0.0"
#endif

int main(int argc, char* argv[]) {
    if (argc > 1) {
        const std::string_view argument{argv[1]};
        if (argument == "--version" || argument == "-V") {
            std::cout << "UNISON native companion " << UNISON_VERSION << '\n';
            return 0;
        }
        if (argument == "--help" || argument == "-h") {
            std::cout << "UNISON Unified Investigation and Case Intelligence Network\n"
                         "The supported case-management interface is the Python CLI.\n\n"
                         "Usage: python -m unison --help\n"
                         "Native companion options: --help, --version\n";
            return 0;
        }
        std::cerr << "Unsupported native companion option. Use --help.\n";
        return 2;
    }

    std::cout << "UNISON Unified Investigation and Case Intelligence Network "
              << UNISON_VERSION << '\n'
              << "Use 'python -m unison --help' for case-management commands.\n";
    return 0;
}
