from flask import Flask, request, jsonify, render_template, redirect, url_for
from models import db, Team, Project, Vulnerability
from datetime import datetime
import json
import os

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'postgresql://postgres:postgres@db:5432/vulntracker')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)
with app.app_context():
    db.create_all()

def extract_vulns_from_sarif(sarif_data):
    runs = sarif_data.get('runs', [])
    if not runs:
        return []
    results = runs[0].get('results', [])
    vulns = []
    for r in results:
        message = (r.get('message') or {}).get('text') or 'No message'
        level = r.get('level', 'warning')
        vulns.append({
            'title': message,
            'severity': level,
            'status': 'open',
        })
    return vulns

def get_filters():
    team_id = request.args.get('team_id', type=int)
    project_id = request.args.get('project_id', type=int)
    return team_id, project_id

@app.route('/', methods=['GET'])
def dashboard():
    team_id, project_id = get_filters()
    teams = Team.query.order_by(Team.name.asc()).all()

    projects = []
    if team_id:
        projects = Project.query.filter_by(team_id=team_id).order_by(Project.name.asc()).all()
    else:
        projects = Project.query.order_by(Project.name.asc()).all()

    q = Vulnerability.query.join(Project).join(Team)
    if team_id:
        q = q.filter(Project.team_id == team_id)
    if project_id:
        q = q.filter(Vulnerability.project_id == project_id)

    vulns = q.order_by(Vulnerability.created_at.desc()).all()
    return render_template('dashboard.html',
                           vulns=vulns, teams=teams, projects=projects,
                           selected_team_id=team_id, selected_project_id=project_id)

@app.route('/teams', methods=['GET', 'POST'])
def teams():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip() or None
        if not name:
            return render_template('teams.html', teams=Team.query.all(), error='Название команды обязательно')
        if Team.query.filter_by(name=name).first():
            return render_template('teams.html', teams=Team.query.all(), error='Команда с таким именем уже есть')
        db.session.add(Team(name=name, description=description))
        db.session.commit()
        return redirect(url_for('teams'))
    return render_template('teams.html', teams=Team.query.order_by(Team.created_at.desc()).all())

@app.route('/projects', methods=['GET', 'POST'])
def projects():
    teams = Team.query.order_by(Team.name.asc()).all()
    if request.method == 'POST':
        team_id = request.form.get('team_id', type=int)
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip() or None
        if not team_id or not Team.query.get(team_id):
            return render_template('projects.html', projects=Project.query.all(), teams=teams, error='Выбери корректную команду')
        if not name:
            return render_template('projects.html', projects=Project.query.all(), teams=teams, error='Название проекта обязательно')
        # уникальность имени в пределах команды
        if Project.query.filter_by(team_id=team_id, name=name).first():
            return render_template('projects.html', projects=Project.query.all(), teams=teams, error='Такой проект уже есть в команде')
        db.session.add(Project(team_id=team_id, name=name, description=description))
        db.session.commit()
        return redirect(url_for('projects'))
    projects = Project.query.order_by(Project.created_at.desc()).all()
    return render_template('projects.html', projects=projects, teams=teams)

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    teams = Team.query.order_by(Team.name.asc()).all()
    projects = Project.query.order_by(Project.name.asc()).all()

    # API: JSON SARIF
    if request.method == 'POST' and request.content_type and request.content_type.startswith('application/json'):
        sarif = request.get_json(silent=True) or {}
        project_id = request.args.get('project_id', type=int)
        if not project_id or not Project.query.get(project_id):
            return jsonify({'error': 'Укажи корректный project_id в query params'}), 400
        items = extract_vulns_from_sarif(sarif)
        for it in items:
            db.session.add(Vulnerability(
                title=it['title'],
                severity=it['severity'],
                status=it['status'],
                project_id=project_id,
                created_at=datetime.utcnow()
            ))
        db.session.commit()
        return jsonify({'status': 'ok', 'imported': len(items)})

    # Форма: файл .sarif/.json + выбор проекта
    if request.method == 'POST':
        project_id = request.form.get('project_id', type=int)
        if not project_id or not Project.query.get(project_id):
            return render_template('upload.html', teams=teams, projects=projects, error='Выбери проект')
        file = request.files.get('report')
        if not file:
            return render_template('upload.html', teams=teams, projects=projects, error='Файл не выбран')
        try:
            sarif = json.load(file.stream)
        except Exception as e:
            return render_template('upload.html', teams=teams, projects=projects, error=f'Не удалось прочитать файл: {e}')
        items = extract_vulns_from_sarif(sarif)
        for it in items:
            db.session.add(Vulnerability(
                title=it['title'],
                severity=it['severity'],
                status=it['status'],
                project_id=project_id,
                created_at=datetime.utcnow()
            ))
        db.session.commit()
        return redirect(url_for('dashboard', project_id=project_id))

    return render_template('upload.html', teams=teams, projects=projects)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

