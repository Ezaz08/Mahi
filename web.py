from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import create_engine, Column, Integer, String, Boolean, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from passlib.context import CryptContext
from jose import jwt
from datetime import datetime, timedelta

# ---------------- CONFIG ---------------- #

SECRET_KEY = "SUPER_SECRET_HACKATHON_KEY"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

app = FastAPI(title="Hackathon Smart Event Allocation System")

engine = create_engine("sqlite:///./hackathon.db", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# ---------------- ROLES ---------------- #

ROLES = ["Coordinator", "HOD", "Dean", "InstitutionalHead", "Admin"]

APPROVAL_FLOW = ["Coordinator", "HOD", "Dean", "InstitutionalHead"]

# ---------------- MODELS ---------------- #

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True)
    password = Column(String)
    role = Column(String)

class Venue(Base):
    __tablename__ = "venues"
    id = Column(Integer, primary_key=True)
    name = Column(String)
    capacity = Column(Integer)
    occupied = Column(Boolean, default=False)

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    title = Column(String)
    participants = Column(Integer)
    schedule = Column(String)
    status = Column(String, default="Pending")
    approval_stage = Column(Integer, default=0)
    venue_id = Column(Integer, ForeignKey("venues.id"))
    venue = relationship("Venue")

class Resource(Base):
    __tablename__ = "resources"
    id = Column(Integer, primary_key=True)
    name = Column(String)
    quantity = Column(Integer)
    allocated = Column(Integer, default=0)

Base.metadata.create_all(engine)

# ---------------- UTILS ---------------- #

def create_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(token: str = Depends(oauth2_scheme), db=Depends(get_db)):
    payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    user = db.query(User).filter(User.username == payload["sub"]).first()
    if not user:
        raise HTTPException(status_code=401)
    return user

def role_required(required_role):
    def decorator(user=Depends(get_current_user)):
        if user.role != required_role:
            raise HTTPException(status_code=403, detail="Unauthorized")
        return user
    return decorator

# ---------------- AUTH ---------------- #

@app.post("/register")
def register(username: str, password: str, role: str, db=Depends(get_db)):
    if role not in ROLES:
        raise HTTPException(400, "Invalid role")
    hashed = pwd_context.hash(password)
    user = User(username=username, password=hashed, role=role)
    db.add(user)
    db.commit()
    return {"message": "User created"}

@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends(), db=Depends(get_db)):
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not pwd_context.verify(form_data.password, user.password):
        raise HTTPException(status_code=401)
    token = create_token({"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}

# ---------------- VENUE ---------------- #

@app.post("/venue/create")
def create_venue(name: str, capacity: int, user=Depends(role_required("Admin")), db=Depends(get_db)):
    venue = Venue(name=name, capacity=capacity)
    db.add(venue)
    db.commit()
    return {"message": "Venue created"}

# ---------------- EVENT CREATION ---------------- #

@app.post("/event/request")
def request_event(title: str, participants: int, schedule: str, venue_id: int,
                  user=Depends(role_required("Coordinator")), db=Depends(get_db)):

    venue = db.query(Venue).filter(Venue.id == venue_id).first()
    if not venue:
        raise HTTPException(404, "Venue not found")

    if participants > venue.capacity:
        raise HTTPException(400, detail="Capacity exceeded")

    if venue.occupied:
        raise HTTPException(400, detail="Venue already occupied")

    event = Event(title=title, participants=participants,
                  schedule=schedule, venue=venue)

    db.add(event)
    db.commit()
    return {"message": "Event request submitted"}

# ---------------- APPROVAL ---------------- #

@app.post("/event/approve/{event_id}")
def approve_event(event_id: int, user=Depends(get_current_user), db=Depends(get_db)):
    event = db.query(Event).filter(Event.id == event_id).first()
    if not event:
        raise HTTPException(404)

    expected_role = APPROVAL_FLOW[event.approval_stage]

    if user.role != expected_role:
        raise HTTPException(403, detail=f"Approval must follow order. Expected {expected_role}")

    event.approval_stage += 1

    if event.approval_stage == len(APPROVAL_FLOW):
        event.status = "Approved"
        event.venue.occupied = True

    db.commit()
    return {"message": f"Approved by {user.role}"}

# ---------------- REJECTION ---------------- #

@app.post("/event/reject/{event_id}")
def reject_event(event_id: int, reason: str,
                 user=Depends(get_current_user), db=Depends(get_db)):
    event = db.query(Event).filter(Event.id == event_id).first()
    if not event:
        raise HTTPException(404)

    event.status = f"Rejected: {reason}"
    db.commit()

    return {"message": "Rejected with explanation"}

# ---------------- COMPLETE EVENT ---------------- #

@app.post("/event/complete/{event_id}")
def complete_event(event_id: int,
                   user=Depends(role_required("Admin")), db=Depends(get_db)):
    event = db.query(Event).filter(Event.id == event_id).first()
    if not event:
        raise HTTPException(404)

    event.status = "Completed"
    event.venue.occupied = False
    db.commit()

    return {"message": "Event completed and resources released"}

# ---------------- DASHBOARD ---------------- #

@app.get("/dashboard")
def dashboard(user=Depends(get_current_user), db=Depends(get_db)):

    if user.role == "Coordinator":
        events = db.query(Event).all()
        return {"My Event View": [e.title for e in events]}

    if user.role == "HOD":
        return {"Department View": db.query(Event).all()}

    if user.role == "Dean":
        return {"Full Venue State": db.query(Venue).all()}

    if user.role in ["InstitutionalHead", "Admin"]:
        return {
            "All Events": db.query(Event).all(),
            "All Venues": db.query(Venue).all(),
            "All Resources": db.query(Resource).all()
        }
    