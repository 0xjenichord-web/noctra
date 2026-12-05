using System.Data.SqlClient;

public class Database {
    public void Connect() {
        // ❌ VULNERABLE: Hardcoded credentials in connection string
        string connString = "Server=myServerAddress;Database=myDataBase;Uid=myUsername;Password=mySuperSecretPassword123;";
        using (SqlConnection conn = new SqlConnection(connString)) {
            conn.Open();
        }
    }
}
