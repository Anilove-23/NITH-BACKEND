CREATE SEQUENCE IF NOT EXISTS outpass_sync_publish_seq;

CREATE TABLE IF NOT EXISTS outpass_sync_event (
    id BIGSERIAL PRIMARY KEY,
    outpass_id TEXT NOT NULL,
    hostel_id UUID,
    published_seq BIGINT UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS outpass_sync_unpublished_idx
    ON outpass_sync_event(id) WHERE published_seq IS NULL;
CREATE INDEX IF NOT EXISTS outpass_sync_hostel_seq_idx
    ON outpass_sync_event(hostel_id, published_seq);

CREATE OR REPLACE FUNCTION record_outpass_sync_event() RETURNS trigger AS $$
DECLARE
    target_id TEXT;
    target_student TEXT;
    target_hostel UUID;
BEGIN
    IF TG_OP = 'DELETE' THEN
        target_id := OLD.id;
        target_student := OLD.student_id;
    ELSE
        target_id := NEW.id;
        target_student := NEW.student_id;
    END IF;
    SELECT s.hostel_id INTO target_hostel FROM students s WHERE s.id = target_student;
    IF target_hostel IS NULL THEN
        SELECT e.hostel_id INTO target_hostel FROM outpass_sync_event e
        WHERE e.outpass_id = target_id ORDER BY e.id DESC LIMIT 1;
    END IF;
    INSERT INTO outpass_sync_event(outpass_id, hostel_id) VALUES (target_id, target_hostel);
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'outpass_sync_event_trigger') THEN
        CREATE TRIGGER outpass_sync_event_trigger
        AFTER INSERT OR UPDATE OR DELETE ON outpass
        FOR EACH ROW EXECUTE FUNCTION record_outpass_sync_event();
    END IF;
END $$;

CREATE OR REPLACE FUNCTION record_student_hostel_sync_events() RETURNS trigger AS $$
BEGIN
    IF OLD.hostel_id IS DISTINCT FROM NEW.hostel_id THEN
        INSERT INTO outpass_sync_event(outpass_id, hostel_id)
        SELECT o.id, OLD.hostel_id FROM outpass o WHERE o.student_id = NEW.id;
        INSERT INTO outpass_sync_event(outpass_id, hostel_id)
        SELECT o.id, NEW.hostel_id FROM outpass o WHERE o.student_id = NEW.id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'student_hostel_sync_event_trigger') THEN
        CREATE TRIGGER student_hostel_sync_event_trigger
        AFTER UPDATE OF hostel_id ON students
        FOR EACH ROW EXECUTE FUNCTION record_student_hostel_sync_events();
    END IF;
END $$;
