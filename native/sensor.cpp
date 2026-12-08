// Simulated sensor payload generator; no network access or hardware dependencies.
#include <iostream>
int main() {
    for (int seq=1; seq<=3; ++seq) {
        int temperature = 24 + 12 * (seq-1);
        std::cout << "{\"seq\":" << seq << ",\"temperature\":" << temperature
                  << ",\"humidity\":50}\n";
    }
}
