import Foundation

class NetworkManager {
    func fetchData() {
        // ❌ VULNERABLE: Using HTTP instead of HTTPS
        let url = URL(string: "http://api.example.com/v1/users")!
        let task = URLSession.shared.dataTask(with: url) { data, response, error in
            // Handle response
        }
        task.resume()
    }
}
