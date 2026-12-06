// A setup tool asks for the shop's name at the terminal.
#include <iostream>

int main()
{
    char name[32];
    std::cout << "Shop name: ";
    std::cin >> name;  // expect: own-c-cin
    std::cout << "Hello " << name << "\n";
    return 0;
}
