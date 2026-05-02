const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// SQLite Database
const db = new sqlite3.Database('./flowtrack.db');

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';

// Initialize database tables
async function initDatabase() {
    // Create users table
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'Member',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Create projects table
    db.run(`CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        description TEXT,
        created_by INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(created_by) REFERENCES users(id)
    )`);

    // Create project_members table
    db.run(`CREATE TABLE IF NOT EXISTS project_members (
        project_id INTEGER,
        user_id INTEGER,
        PRIMARY KEY(project_id, user_id),
        FOREIGN KEY(project_id) REFERENCES projects(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
    )`);

    // Create tasks table
    db.run(`CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        description TEXT,
        status TEXT DEFAULT 'Todo',
        priority TEXT DEFAULT 'Medium',
        due_date TEXT,
        assigned_to INTEGER,
        project_id INTEGER,
        created_by INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(assigned_to) REFERENCES users(id),
        FOREIGN KEY(project_id) REFERENCES projects(id),
        FOREIGN KEY(created_by) REFERENCES users(id)
    )`);

    // Insert default admin if not exists
    db.get('SELECT * FROM users WHERE email = ?', ['admin@flowtrack.com'], async (err, row) => {
        if (err) {
            console.error('Error checking admin:', err);
            return;
        }
        if (!row) {
            const hashedPassword = await bcrypt.hash('admin123', 10);
            db.run('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)',
                ['Admin User', 'admin@flowtrack.com', hashedPassword, 'Admin'],
                (err) => {
                    if (err) console.error('Error creating admin:', err);
                    else console.log('✅ Default admin created');
                }
            );
        }
    });

    // Insert default member
    db.get('SELECT * FROM users WHERE email = ?', ['member@flowtrack.com'], async (err, row) => {
        if (err) {
            console.error('Error checking member:', err);
            return;
        }
        if (!row) {
            const hashedPassword = await bcrypt.hash('member123', 10);
            db.run('INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)',
                ['Team Member', 'member@flowtrack.com', hashedPassword, 'Member'],
                (err) => {
                    if (err) console.error('Error creating member:', err);
                    else console.log('✅ Default member created');
                }
            );
        }
    });

    console.log('✅ SQLite Database initialized successfully');
}

// Helper function for db queries with promises
const dbGet = (sql, params = []) => {
    return new Promise((resolve, reject) => {
        db.get(sql, params, (err, result) => {
            if (err) reject(err);
            else resolve(result);
        });
    });
};

const dbAll = (sql, params = []) => {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
};

const dbRun = (sql, params = []) => {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function(err) {
            if (err) reject(err);
            else resolve({ lastID: this.lastID, changes: this.changes });
        });
    });
};

// Authentication middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ error: 'Access token required' });
    }
    
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid or expired token' });
        req.user = user;
        next();
    });
};

// Role-based middleware
const requireAdmin = (req, res, next) => {
    if (req.user.role !== 'Admin') {
        return res.status(403).json({ error: 'Admin access required' });
    }
    next();
};

// ==================== AUTH ROUTES ====================
app.post('/api/auth/signup', async (req, res) => {
    try {
        const { name, email, password, role = 'Member' } = req.body;
        
        if (!name || !email || !password) {
            return res.status(400).json({ error: 'All fields are required' });
        }
        
        const existingUser = await dbGet('SELECT * FROM users WHERE email = ?', [email]);
        if (existingUser) {
            return res.status(400).json({ error: 'Email already registered' });
        }
        
        const hashedPassword = await bcrypt.hash(password, 10);
        
        const result = await dbRun(
            'INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)',
            [name, email, hashedPassword, role]
        );
        
        const user = { id: result.lastID, name, email, role };
        const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
        
        res.json({ user, token });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        const user = await dbGet('SELECT * FROM users WHERE email = ?', [email]);
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const validPassword = await bcrypt.compare(password, user.password);
        
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
        res.json({ user: { id: user.id, name: user.name, email: user.email, role: user.role }, token });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// ==================== PROJECT ROUTES ====================
app.get('/api/projects', authenticateToken, async (req, res) => {
    try {
        let projects;
        
        if (req.user.role === 'Admin') {
            projects = await dbAll('SELECT * FROM projects ORDER BY created_at DESC');
        } else {
            projects = await dbAll(`
                SELECT DISTINCT p.* FROM projects p
                LEFT JOIN project_members pm ON p.id = pm.project_id
                WHERE p.created_by = ? OR pm.user_id = ?
                ORDER BY p.created_at DESC
            `, [req.user.id, req.user.id]);
        }
        
        // Get members for each project
        const projectsWithMembers = await Promise.all(projects.map(async (project) => {
            const members = await dbAll(
                'SELECT u.id, u.name, u.email FROM users u JOIN project_members pm ON u.id = pm.user_id WHERE pm.project_id = ?',
                [project.id]
            );
            return { ...project, members };
        }));
        
        res.json(projectsWithMembers);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/projects', authenticateToken, async (req, res) => {
    try {
        const { name, description } = req.body;
        
        if (!name) {
            return res.status(400).json({ error: 'Project name required' });
        }
        
        const result = await dbRun(
            'INSERT INTO projects (name, description, created_by) VALUES (?, ?, ?)',
            [name, description, req.user.id]
        );
        
        const newProject = await dbGet('SELECT * FROM projects WHERE id = ?', [result.lastID]);
        res.json(newProject);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/api/projects/:id', authenticateToken, async (req, res) => {
    try {
        const projectId = req.params.id;
        const { name, description } = req.body;
        
        const project = await dbGet('SELECT * FROM projects WHERE id = ?', [projectId]);
        if (!project) {
            return res.status(404).json({ error: 'Project not found' });
        }
        
        if (req.user.role !== 'Admin' && project.created_by !== req.user.id) {
            return res.status(403).json({ error: 'Permission denied' });
        }
        
        await dbRun(
            'UPDATE projects SET name = ?, description = ? WHERE id = ?',
            [name, description, projectId]
        );
        
        const updatedProject = await dbGet('SELECT * FROM projects WHERE id = ?', [projectId]);
        res.json(updatedProject);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/projects/:id', authenticateToken, async (req, res) => {
    try {
        const projectId = req.params.id;
        
        const project = await dbGet('SELECT * FROM projects WHERE id = ?', [projectId]);
        if (!project) {
            return res.status(404).json({ error: 'Project not found' });
        }
        
        if (req.user.role !== 'Admin' && project.created_by !== req.user.id) {
            return res.status(403).json({ error: 'Permission denied' });
        }
        
        await dbRun('DELETE FROM projects WHERE id = ?', [projectId]);
        await dbRun('DELETE FROM project_members WHERE project_id = ?', [projectId]);
        await dbRun('DELETE FROM tasks WHERE project_id = ?', [projectId]);
        
        res.json({ message: 'Project deleted successfully' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/projects/:id/members', authenticateToken, async (req, res) => {
    try {
        const projectId = req.params.id;
        const { userId } = req.body;
        
        const project = await dbGet('SELECT * FROM projects WHERE id = ?', [projectId]);
        if (!project) {
            return res.status(404).json({ error: 'Project not found' });
        }
        
        if (req.user.role !== 'Admin' && project.created_by !== req.user.id) {
            return res.status(403).json({ error: 'Permission denied' });
        }
        
        await dbRun(
            'INSERT OR IGNORE INTO project_members (project_id, user_id) VALUES (?, ?)',
            [projectId, userId]
        );
        
        res.json({ message: 'Member added successfully' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// ==================== TASK ROUTES ====================
app.get('/api/tasks', authenticateToken, async (req, res) => {
    try {
        let tasks;
        
        if (req.user.role === 'Admin') {
            tasks = await dbAll(`
                SELECT t.*, p.name as project_name, u.name as assigned_name 
                FROM tasks t 
                LEFT JOIN projects p ON t.project_id = p.id 
                LEFT JOIN users u ON t.assigned_to = u.id 
                ORDER BY t.created_at DESC
            `);
        } else {
            tasks = await dbAll(`
                SELECT DISTINCT t.*, p.name as project_name, u.name as assigned_name 
                FROM tasks t
                LEFT JOIN projects p ON t.project_id = p.id
                LEFT JOIN users u ON t.assigned_to = u.id
                WHERE t.assigned_to = ? OR p.created_by = ?
                ORDER BY t.created_at DESC
            `, [req.user.id, req.user.id]);
        }
        
        res.json(tasks);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/tasks', authenticateToken, async (req, res) => {
    try {
        const { title, description, status, priority, dueDate, assignedTo, projectId } = req.body;
        
        if (!title || !projectId) {
            return res.status(400).json({ error: 'Title and project ID required' });
        }
        
        const result = await dbRun(
            `INSERT INTO tasks (title, description, status, priority, due_date, assigned_to, project_id, created_by) 
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [title, description, status || 'Todo', priority || 'Medium', dueDate, assignedTo, projectId, req.user.id]
        );
        
        const newTask = await dbGet('SELECT * FROM tasks WHERE id = ?', [result.lastID]);
        res.json(newTask);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/api/tasks/:id', authenticateToken, async (req, res) => {
    try {
        const taskId = req.params.id;
        const updates = req.body;
        
        const task = await dbGet('SELECT * FROM tasks WHERE id = ?', [taskId]);
        if (!task) {
            return res.status(404).json({ error: 'Task not found' });
        }
        
        const project = await dbGet('SELECT * FROM projects WHERE id = ?', [task.project_id]);
        const isAdmin = req.user.role === 'Admin';
        const isCreator = project?.created_by === req.user.id;
        const isAssigned = task.assigned_to === req.user.id;
        
        if (!isAdmin && !isCreator && !isAssigned) {
            return res.status(403).json({ error: 'Permission denied' });
        }
        
        const fields = Object.keys(updates);
        const setClause = fields.map(f => `${f} = ?`).join(', ');
        const values = [...Object.values(updates), taskId];
        
        await dbRun(`UPDATE tasks SET ${setClause} WHERE id = ?`, values);
        
        const updatedTask = await dbGet('SELECT * FROM tasks WHERE id = ?', [taskId]);
        res.json(updatedTask);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/tasks/:id', authenticateToken, async (req, res) => {
    try {
        const taskId = req.params.id;
        
        const task = await dbGet('SELECT * FROM tasks WHERE id = ?', [taskId]);
        if (!task) {
            return res.status(404).json({ error: 'Task not found' });
        }
        
        const project = await dbGet('SELECT * FROM projects WHERE id = ?', [task.project_id]);
        
        if (req.user.role !== 'Admin' && project?.created_by !== req.user.id) {
            return res.status(403).json({ error: 'Permission denied' });
        }
        
        await dbRun('DELETE FROM tasks WHERE id = ?', [taskId]);
        res.json({ message: 'Task deleted successfully' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/users', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const users = await dbAll('SELECT id, name, email, role FROM users ORDER BY name');
        res.json(users);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Serve frontend
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start server
initDatabase();
app.listen(PORT, () => {
    console.log(`🚀 Server running on http://localhost:${PORT}`);
    console.log(`📊 Using SQLite database`);
    console.log(`🔑 Demo: admin@flowtrack.com / admin123`);
});