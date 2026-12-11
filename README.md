# Web-Based User Identification System

A secure and responsive web-based identity management portal developed using **Node.js, Express.js, HTML, CSS, JavaScript, and TiDB Cloud**.

The system allows users to create accounts, securely authenticate themselves, and access a personalized profile dashboard. Each registered user is assigned a unique UUID (Universally Unique Identifier), providing a distinct identity within the application.

## Key Features

- **User Registration:** Create an account using a full name, email address, and password.
- **Secure Authentication:** Sign in using registered email credentials and password.
- **Unique User Identification:** Automatically generate a unique UUID for every registered user.
- **Password Security:** Protect user passwords using bcrypt hashing.
- **Session Management:** Maintain authenticated sessions with Express sessions.
- **CSRF Protection:** Validate CSRF tokens to protect sensitive account-related requests.
- **Rate Limiting:** Prevent excessive registration and login attempts.
- **Private User Dashboard:** Allow authenticated users to view their personal profile and unique identification details.
- **Responsive Interface:** Provide a clean, user-friendly experience across desktop, tablet, and mobile devices.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Node.js, Express.js |
| Frontend | HTML5, CSS3, JavaScript |
| Database | TiDB Cloud |
| Database Driver | mysql2 |
| Authentication | Express Sessions |
| Password Security | bcrypt |
| Unique Identification | UUID |
| Security | CSRF Protection, Rate Limiting |

## System Requirements

Before running the application, ensure that the following software is installed:

- Node.js (Version 20 or later)
- A TiDB Cloud cluster with a database user
- npm (Node Package Manager)

## Installation & Setup

Follow these steps to configure and run the project locally.

### Step 1: Configure the Database

1. In TiDB Cloud, create or open a cluster and obtain its host, port, username, and password from the connection details.
2. Connect to the cluster with the TiDB Cloud SQL Editor or a MySQL-compatible client.
3. Execute the complete `database/schema.sql` script. It creates the `useridentification` database and `users` table.

### Step 2: Configure Environment Variables

1. Locate the `.env.example` file in the project directory.
2. Create a copy and rename it to `.env`.
3. Configure your database connection and application security settings.

Example configuration:

```env
DB_HOST=your-tidb-cloud-host
DB_PORT=4000
DB_NAME=useridentification
DB_USER=your-tidb-cloud-username
DB_PASSWORD=your-tidb-cloud-password

SESSION_SECRET=your_long_random_secret_key_here
```

The app connects over TLS and verifies the server certificate. If TiDB Cloud provides a CA certificate for your connection, set `DB_SSL_CA` to its local path. Keep `.env` private and never upload it to a public repository.

### Step 3: Install Dependencies

Open the project directory in the terminal and execute:

```bash
npm install
```

### Step 4: Start the Application

Run the following command:

```bash
npm start
```

For development with automatic server restarts, use:

```bash
npm run dev
```

### Step 5: Access the Application

Once the server starts successfully, open your web browser and navigate to:

**http://localhost:3000**

You can now register a new account, sign in, and access your private user dashboard.

## TiDB Cloud Configuration

Use the connection details shown for your TiDB Cloud cluster:

| Environment Variable | Example Value |
|---|---|
| `DB_HOST` | TiDB Cloud endpoint |
| `DB_PORT` | `4000` |
| `DB_NAME` | `useridentification` |
| `DB_USER` | TiDB Cloud username |
| `DB_PASSWORD` | TiDB Cloud password |
| `DB_SSL_CA` | Optional path to the cluster CA certificate |
| `SESSION_SECRET` | Private random string (32+ characters) |

**Additional Information:**
- The SQL schema is in `database/schema.sql`; it uses MySQL-compatible syntax and can be run in TiDB Cloud SQL Editor.
- Express uses its default in-memory session store. Sessions are cleared when the server restarts; use a persistent session store for production deployments.
- Database connection settings are managed through the `.env` file.
- For production deployment, configure HTTPS and set `NODE_ENV=production`.
- Never expose passwords, session secrets, or other sensitive configuration details.

## Project Structure

```text
Web-Based-User-Identification-System/
│
├── database/
│   └── schema.sql
│
├── public/
│   ├── index.html
│   ├── styles.css
│   └── app.js
│
├── server.js
├── package.json
├── .env.example
└── .gitignore
```

## Application Workflow

1. **Registration:** A new user submits their personal details and creates an account.
2. **Validation:** The server validates the submitted information.
3. **Password Hashing:** The password is securely hashed using bcrypt.
4. **Unique ID Generation:** A UUID is generated and assigned to the new account.
5. **Database Storage:** User information is stored in TiDB Cloud.
6. **Authentication:** Registered users can sign in using their credentials.
7. **Session Creation:** A secure server-side session is established after successful authentication.
8. **Dashboard Access:** Authenticated users can view their private profile and unique user ID.

## Security Considerations

Security is an important part of this application. The following measures are implemented:

- Password hashing using bcrypt.
- Server-side session management.
- CSRF token validation.
- Rate limiting for authentication endpoints.
- Environment-based configuration.
- Protected access to private user information.

For public deployment, additional production security configuration and HTTPS are recommended.

## Project Objective

The primary objective of this project is to develop a secure and reliable web-based user identification system that demonstrates practical implementation of user authentication, database management, session handling, and web application security.

## Future Enhancements

- Email verification during registration.
- Password reset functionality.
- Two-factor authentication (2FA).
- Administrator dashboard and user management.
- User profile editing.
- Login activity and audit logs.

---

**Project Name:** Web-Based User Identification System  
**Backend:** Node.js & Express.js  
**Frontend:** HTML, CSS & JavaScript  
**Database:** TiDB Cloud
**Project Type:** Full-Stack Web Application