// The setup tool done carefully: the read is limited to the array's size, or goes into a string.
#include <iomanip>
#include <iostream>
#include <string>

int main()
{
    char name[32];
    std::cin.width(sizeof name);
    std::cin >> name;
    char city[32];
    std::cin >> std::setw(sizeof city) >> city;
    std::string street;
    std::cin >> street;
    std::cout << name << city << street << "\n";
    return 0;
}
