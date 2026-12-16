module.exports = {
  apps: [
    {
      name: 'ckm-handler',
      script: 'dist/server.js',
      cwd: __dirname,
      instances: 1,
      exec_mode: 'fork',
      autorestart: true,
      watch: false,
      max_memory_restart: '384M',
      min_uptime: '10s',
      max_restarts: 10,
      restart_delay: 3000,
      kill_timeout: 8000,
      node_args: '--max-old-space-size=320',
      env: {
        NODE_ENV: 'production'
      }
    }
  ]
};
